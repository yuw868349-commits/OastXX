package dev.oastxx.engine.vm

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.app.job.JobWorkItem
import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.BatteryManager
import android.os.Binder
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Parcel
import android.os.Parcelable
import android.os.PersistableBundle
import android.os.PowerManager
import android.os.StatFs
import android.os.SystemClock
import android.util.Log
import dev.oastxx.engine.pool.LaunchSpec
import java.lang.reflect.Proxy
import java.util.ArrayDeque

/**
 * 虚拟进程里的 JobScheduler。
 *
 * 给虚拟 Context 造一个真的 JobSchedulerImpl 壳，背后接这个代理：
 * 虚拟包名下的 Job 自己排期，主线程 Handler 计时，约束看宿主真实的充电、待机、网络、存储状态，
 * 到点把虚拟 JobService 起在占位进程里跑，dequeueWork、jobFinished、失败退避、
 * 周期重排、超时停任务都照系统那套走；包名不对或调度别家包的直接拒掉。
 */
object VirtualJobScheduler {
    private const val TAG = "OastXX"
    private const val MAX_EXECUTION_MS = 10 * 60 * 1000L
    private const val CONSTRAINT_POLL_MS = 10_000L
    private const val MIN_BACKOFF_MS = 10_000L
    private const val STOP_WATCHDOG_MS = 15_000L
    private const val MIN_STORAGE_BYTES = 50L * 1024 * 1024

    private class JobRecord(
        val namespace: String,
        val job: JobInfo,
        val key: String,
        var scheduledAt: Long,
    ) {
        val workQueue = ArrayDeque<JobWorkItem>()
        @Volatile
        var nextRunElapsed: Long = 0L
        var failures: Int = 0
    }

    private class RunningJob(
        val record: JobRecord,
        val binder: CallbackBinder,
        val params: JobParameters,
    ) {
        var service: JobService? = null
        var jobInterface: Any? = null
        var stopRequested = false
        var finished = false
        val activeWork = HashMap<Int, JobWorkItem>()
        lateinit var timeoutRunnable: Runnable
        lateinit var stopWatchdog: Runnable
    }

    private class CallbackBinder(private val onCall: (String, Array<out Any?>) -> Any?) : Binder() {
        lateinit var runningJob: RunningJob

        init {
            val iface = Class.forName("android.app.job.IJobCallback")
            val owner = Proxy.newProxyInstance(iface.classLoader, arrayOf(iface)) { _, method, args ->
                val result = when (method.name) {
                    "asBinder" -> this
                    else -> onCall(method.name, args ?: emptyArray())
                }
                when {
                    result != null -> result
                    method.returnType == Boolean::class.javaPrimitiveType -> false
                    method.returnType == Int::class.javaPrimitiveType -> 0
                    method.returnType == Long::class.javaPrimitiveType -> 0L
                    else -> null
                }
            }
            val attach = HiddenApi.method(
                Binder::class.java,
                "attachInterface",
                Class.forName("android.os.IInterface"),
                String::class.java,
            )
            attach.invoke(this, owner, "android.app.job.IJobCallback")
        }
    }

    private val lock = Any()
    private val jobs = LinkedHashMap<String, JobRecord>()
    private val running = HashMap<String, RunningJob>()

    @Volatile
    private var boundSpec: LaunchSpec? = null

    @Volatile
    private var hostContext: Context? = null

    private var handler: Handler? = null
    private val scanRunnable = Runnable { scan() }

    private val jobSchedulerInterface: Class<*> by lazy { Class.forName("android.app.job.IJobScheduler") }
    private val jobServiceInterface: Class<*> by lazy { Class.forName("android.app.job.IJobService") }
    private val jobServiceAsInterface: java.lang.reflect.Method by lazy {
        HiddenApi.method(Class.forName("android.app.job.IJobService\$Stub"), "asInterface", IBinder::class.java)
    }
    private val startJobMethod by lazy {
        HiddenApi.method(jobServiceInterface, "startJob", JobParameters::class.java)
    }
    private val stopJobMethod by lazy {
        HiddenApi.method(jobServiceInterface, "stopJob", JobParameters::class.java)
    }
    private val workIdMethod by lazy { HiddenApi.method(JobWorkItem::class.java, "getWorkId") }
    private val sliceCtor by lazy {
        HiddenApi.constructor(Class.forName("android.content.pm.ParceledListSlice"), List::class.java)
    }
    private val jobCreator by lazy {
        HiddenApi.field(JobInfo::class.java, "CREATOR").get(null) as Parcelable.Creator<*>
    }
    private val paramsCtor by lazy {
        HiddenApi.constructor(
            JobParameters::class.java,
            IBinder::class.java,
            String::class.java,
            Int::class.javaPrimitiveType!!,
            PersistableBundle::class.java,
            Bundle::class.java,
            ClipData::class.java,
            Int::class.javaPrimitiveType!!,
            Boolean::class.javaPrimitiveType!!,
            Boolean::class.javaPrimitiveType!!,
            Boolean::class.javaPrimitiveType!!,
            arrayOf<Uri>().javaClass,
            arrayOf<String>().javaClass,
            Network::class.java,
        )
    }

    /** 造一个挂在虚拟 Context 上的 JobScheduler。 */
    fun create(spec: LaunchSpec, context: Context, host: Context): JobScheduler {
        boundSpec = spec
        hostContext = host.applicationContext
        val proxy = Proxy.newProxyInstance(
            jobSchedulerInterface.classLoader,
            arrayOf(jobSchedulerInterface),
        ) { _, method, args ->
            if (method.declaringClass == Any::class.java) {
                objectMethod(method.name, args)
            } else {
                route(spec, method.name, args ?: emptyArray())
            }
        }
        val ctor = HiddenApi.constructor(
            Class.forName("android.app.JobSchedulerImpl"),
            Context::class.java,
            jobSchedulerInterface,
        )
        return ctor.newInstance(context, proxy) as JobScheduler
    }

    private fun objectMethod(name: String, args: Array<out Any?>?): Any? = when (name) {
        "toString" -> "OastXX-JobScheduler"
        "hashCode" -> System.identityHashCode(this)
        "equals" -> args?.getOrNull(0) === this
        else -> null
    }

    private fun route(spec: LaunchSpec, name: String, raw: Array<out Any?>): Any? = when (name) {
        "schedule" -> schedule(spec, raw.getOrNull(0) as? String, raw.getOrNull(1) as? JobInfo, null)
        "enqueue" -> enqueue(
            spec,
            raw.getOrNull(0) as? String,
            raw.getOrNull(1) as? JobInfo,
            raw.getOrNull(2) as? JobWorkItem,
        )
        "scheduleAsPackage" -> JobScheduler.RESULT_FAILURE
        "cancel" -> {
            cancel(raw.getOrNull(0) as? String, raw.getOrNull(1) as? Int ?: -1)
            null
        }
        "cancelAll" -> {
            cancelAll()
            null
        }
        "cancelAllInNamespace" -> {
            cancelNamespace(raw.getOrNull(0) as? String)
            null
        }
        "getAllPendingJobs" -> pendingAllNamespaces()
        "getAllPendingJobsInNamespace" -> slice(pendingInNamespace(raw.getOrNull(0) as? String))
        "getPendingJob" -> pendingJob(raw.getOrNull(0) as? String, raw.getOrNull(1) as? Int ?: -1)
        "getPendingJobReason" -> pendingJobReason(raw.getOrNull(0) as? String, raw.getOrNull(1) as? Int ?: -1)
        "getStartedJobs" -> startedJobs()
        "getAllJobSnapshots" -> slice(emptyList<JobInfo>())
        "canRunUserInitiatedJobs", "hasRunUserInitiatedJobsPermission" -> false
        "registerUserVisibleJobObserver", "unregisterUserVisibleJobObserver",
        "notePendingUserRequestedAppStop" -> null
        else -> zeroOf(jobSchedulerInterface.methods.firstOrNull { it.name == name }?.returnType)
    }

    private fun schedule(spec: LaunchSpec, namespace: String?, job: JobInfo?, workItem: JobWorkItem?): Int {
        if (job == null) return JobScheduler.RESULT_FAILURE
        val service = job.service ?: return JobScheduler.RESULT_FAILURE
        if (service.packageName != spec.packageName) return JobScheduler.RESULT_FAILURE
        val copy = copyJob(job)
        val ns = namespace ?: ""
        val key = keyOf(ns, copy.id)
        synchronized(lock) {
            val old = jobs[key]
            val now = SystemClock.elapsedRealtime()
            val record = JobRecord(ns, copy, key, now)
            if (workItem != null) record.workQueue.addLast(workItem)
            record.nextRunElapsed = firstRunElapsed(copy, now)
            jobs[key] = record
            if (old != null) stopRunningLocked(old)
            ensureHandlerLocked()
            rescheduleLocked()
        }
        return JobScheduler.RESULT_SUCCESS
    }

    private fun enqueue(
        spec: LaunchSpec,
        namespace: String?,
        job: JobInfo?,
        workItem: JobWorkItem?,
    ): Int {
        if (job == null) return JobScheduler.RESULT_FAILURE
        val service = job.service ?: return JobScheduler.RESULT_FAILURE
        if (service.packageName != spec.packageName) return JobScheduler.RESULT_FAILURE
        if (workItem != null) {
            val ns = namespace ?: ""
            val key = keyOf(ns, job.id)
            var appended = false
            synchronized(lock) {
                val existing = jobs[key]
                if (existing != null) {
                    existing.workQueue.addLast(workItem)
                    val now = SystemClock.elapsedRealtime()
                    if (existing.key !in running && existing.nextRunElapsed > now) {
                        existing.nextRunElapsed = now
                        ensureHandlerLocked()
                        rescheduleLocked()
                    }
                    appended = true
                }
            }
            if (appended) return JobScheduler.RESULT_SUCCESS
        }
        return schedule(spec, namespace, job, workItem)
    }

    private fun cancel(namespace: String?, id: Int) {
        val key = keyOf(namespace ?: "", id)
        synchronized(lock) {
            val record = jobs.remove(key)
            if (record != null) stopRunningLocked(record)
            rescheduleLocked()
        }
    }

    private fun cancelNamespace(namespace: String?) {
        val ns = namespace ?: ""
        synchronized(lock) {
            val iterator = jobs.entries.iterator()
            while (iterator.hasNext()) {
                val entry = iterator.next()
                if (entry.value.namespace == ns) {
                    val record = entry.value
                    iterator.remove()
                    stopRunningLocked(record)
                }
            }
            rescheduleLocked()
        }
    }

    private fun cancelAll() {
        synchronized(lock) {
            val all = jobs.values.toList()
            jobs.clear()
            for (record in all) stopRunningLocked(record)
            rescheduleLocked()
        }
    }

    private fun pendingInNamespace(namespace: String?): List<JobInfo> = synchronized(lock) {
        val wanted = namespace ?: ""
        jobs.values.asSequence()
            .filter { it.namespace == wanted && it.key !in running }
            .map { copyJob(it.job) }
            .toList()
    }

    private fun pendingAllNamespaces(): Map<*, *> = synchronized(lock) {
        val grouped = LinkedHashMap<String, MutableList<JobInfo>>()
        for (record in jobs.values) {
            if (record.key in running) continue
            grouped.getOrPut(record.namespace) { ArrayList() } += copyJob(record.job)
        }
        val result = LinkedHashMap<String?, Any>()
        for ((namespace, list) in grouped) {
            result[if (namespace.isEmpty()) null else namespace] = slice(list)
        }
        result
    }

    private fun pendingJob(namespace: String?, id: Int): JobInfo? = synchronized(lock) {
        val record = jobs[keyOf(namespace ?: "", id)] ?: return null
        if (record.key in running) return null
        copyJob(record.job)
    }

    private fun pendingJobReason(namespace: String?, id: Int): Int {
        val host = hostContext ?: return JobScheduler.PENDING_JOB_REASON_INVALID_JOB_ID
        val key = keyOf(namespace ?: "", id)
        synchronized(lock) {
            val record = jobs[key] ?: return JobScheduler.PENDING_JOB_REASON_INVALID_JOB_ID
            if (key in running) return JobScheduler.PENDING_JOB_REASON_EXECUTING
            val blocked = constraintBlockReason(record.job, host)
            if (blocked != 0) return blocked
            if (record.nextRunElapsed > SystemClock.elapsedRealtime()) {
                return JobScheduler.PENDING_JOB_REASON_CONSTRAINT_MINIMUM_LATENCY
            }
            return JobScheduler.PENDING_JOB_REASON_APP
        }
    }

    private fun startedJobs(): List<JobInfo> = synchronized(lock) {
        running.values.map { copyJob(it.record.job) }
    }

    private fun slice(list: List<JobInfo>): Any = sliceCtor.newInstance(list)

    private fun scan() {
        val spec = boundSpec ?: return
        val host = hostContext ?: return
        val now = SystemClock.elapsedRealtime()
        val due = ArrayList<Pair<JobRecord, Boolean>>()
        synchronized(lock) {
            var nextScan: Long? = null
            for (record in jobs.values) {
                if (record.key in running) continue
                if (record.nextRunElapsed <= now) {
                    val deadline = record.job.maxExecutionDelayMillis
                    val deadlineHit = deadline > 0L && now >= record.scheduledAt + deadline
                    if (deadlineHit || constraintBlockReason(record.job, host) == 0) {
                        due += record to deadlineHit
                    } else {
                        val poll = now + CONSTRAINT_POLL_MS
                        val current = nextScan
                        if (current == null || poll < current) nextScan = poll
                    }
                } else {
                    val current = nextScan
                    if (current == null || record.nextRunElapsed < current) {
                        nextScan = record.nextRunElapsed
                    }
                }
            }
            val h = handler
            if (h != null) {
                h.removeCallbacks(scanRunnable)
                val target = nextScan
                if (target != null) h.postDelayed(scanRunnable, (target - now).coerceAtLeast(0L))
            }
        }
        for ((record, deadlineHit) in due) startJob(spec, host, record, deadlineHit)
    }

    private fun startJob(spec: LaunchSpec, host: Context, record: JobRecord, overrideDeadline: Boolean) {
        synchronized(lock) {
            if (jobs[record.key] !== record || record.key in running) return
        }
        val job = record.job
        val className = job.service?.className ?: return
        val holder = arrayOfNulls<CallbackBinder>(1)
        val binder = CallbackBinder { name, args -> onCallback(holder[0], name, args) }
        holder[0] = binder
        val params = try {
            newParams(binder, record, overrideDeadline)
        } catch (t: Throwable) {
            Log.e(TAG, "JobParameters 造不出来：${job.id}", t)
            failRecord(record)
            return
        }
        val runningJob = RunningJob(record, binder, params)
        binder.runningJob = runningJob
        runningJob.timeoutRunnable = Runnable { onTimeout(runningJob) }
        runningJob.stopWatchdog = Runnable { if (!runningJob.finished) finishJob(runningJob, false) }
        val environment = try {
            VirtualProcess.environment(host)
        } catch (t: Throwable) {
            Log.e(TAG, "虚拟环境没准备好，Job ${job.id} 稍后再试", t)
            failRecord(record)
            return
        }
        val service = try {
            val instance = VirtualServiceHost.instantiate(environment, className)
            if (instance !is JobService) throw VirtualLoadException("$className 不是 JobService")
            VirtualServiceHost.attach(environment, className, instance)
            instance.onCreate()
            instance
        } catch (t: Throwable) {
            Log.e(TAG, "虚拟 JobService 起不来：$className", t)
            failRecord(record)
            return
        }
        val jobInterface = try {
            val serviceBinder = service.onBind(Intent()) ?: throw IllegalStateException("onBind 没给 binder")
            jobServiceAsInterface.invoke(null, serviceBinder)
                ?: throw IllegalStateException("asInterface 拿不到 IJobService")
        } catch (t: Throwable) {
            Log.e(TAG, "虚拟 JobService 绑不上：$className", t)
            destroyService(service)
            failRecord(record)
            return
        }
        runningJob.service = service
        runningJob.jobInterface = jobInterface
        val stale = synchronized(lock) {
            if (jobs[record.key] !== record) {
                true
            } else {
                running[record.key] = runningJob
                if (job.isPeriodic) {
                    record.nextRunElapsed = SystemClock.elapsedRealtime() + periodicInterval(job)
                }
                false
            }
        }
        if (stale) {
            destroyService(service)
            return
        }
        handler?.postDelayed(runningJob.timeoutRunnable, MAX_EXECUTION_MS)
        try {
            startJobMethod.invoke(jobInterface, params)
        } catch (t: Throwable) {
            Log.e(TAG, "startJob 调不动：$className", t)
            finishJob(runningJob, false)
        }
    }

    private fun onCallback(binder: CallbackBinder?, name: String, args: Array<out Any?>): Any? {
        val rj = binder?.runningJob ?: return null
        return when (name) {
            "acknowledgeStartMessage" -> {
                val started = args.getOrNull(1) as? Boolean ?: false
                if (!started) finishJob(rj, false)
                null
            }
            "acknowledgeStopMessage" -> {
                val wants = args.getOrNull(1) as? Boolean ?: false
                finishJob(rj, wants)
                null
            }
            "jobFinished" -> {
                val wants = args.getOrNull(1) as? Boolean ?: false
                finishJob(rj, wants)
                null
            }
            "dequeueWork" -> {
                synchronized(lock) {
                    val item: JobWorkItem? = rj.record.workQueue.pollFirst()
                    if (item != null) {
                        val rawId = runCatching { workIdMethod.invoke(item) }.getOrNull()
                        val workId = (rawId as? Int) ?: -1
                        if (workId >= 0) rj.activeWork[workId] = item
                    }
                    item
                }
            }
            "completeWork" -> {
                val workId = args.getOrNull(1) as? Int ?: -1
                synchronized(lock) { rj.activeWork.remove(workId) != null }
            }
            else -> null
        }
    }

    private fun finishJob(rj: RunningJob, wantsReschedule: Boolean) {
        synchronized(lock) {
            if (rj.finished) return
            rj.finished = true
            if (running[rj.record.key] === rj) running.remove(rj.record.key)
        }
        handler?.removeCallbacks(rj.timeoutRunnable)
        handler?.removeCallbacks(rj.stopWatchdog)
        rj.service?.let { destroyService(it) }
        val record = rj.record
        synchronized(lock) {
            if (jobs[record.key] !== record) {
                rescheduleLocked()
                return
            }
            val now = SystemClock.elapsedRealtime()
            val job = record.job
            if (job.isPeriodic) {
                record.nextRunElapsed = now + periodicInterval(job)
                record.scheduledAt = now
                record.failures = 0
            } else if (wantsReschedule) {
                record.failures += 1
                record.nextRunElapsed = now + backoffDelay(record)
            } else if (record.workQueue.isNotEmpty()) {
                // 这轮没把排队的活取完，留点喘息再叫下一轮，免得原地打转。
                record.nextRunElapsed = now + MIN_BACKOFF_MS
            } else {
                jobs.remove(record.key)
            }
            rescheduleLocked()
        }
    }

    private fun onTimeout(rj: RunningJob) {
        if (rj.finished) return
        val interfaceObj = rj.jobInterface ?: return
        synchronized(lock) {
            if (rj.stopRequested) return
            rj.stopRequested = true
        }
        handler?.postDelayed(rj.stopWatchdog, STOP_WATCHDOG_MS)
        runCatching { stopJobMethod.invoke(interfaceObj, rj.params) }
            .onFailure { finishJob(rj, false) }
    }

    private fun stopRunningLocked(record: JobRecord) {
        val rj = running[record.key] ?: return
        if (rj.stopRequested) return
        rj.stopRequested = true
        val interfaceObj = rj.jobInterface ?: return
        handler?.postDelayed(rj.stopWatchdog, STOP_WATCHDOG_MS)
        runCatching { stopJobMethod.invoke(interfaceObj, rj.params) }
            .onFailure { finishJob(rj, false) }
    }

    private fun failRecord(record: JobRecord) {
        synchronized(lock) {
            if (jobs[record.key] === record) jobs.remove(record.key)
            rescheduleLocked()
        }
    }

    private fun destroyService(service: JobService) {
        runCatching { service.onUnbind(Intent()) }
        runCatching { service.onDestroy() }
    }

    private fun ensureHandlerLocked() {
        if (handler == null) handler = Handler(Looper.getMainLooper())
    }

    private fun rescheduleLocked() {
        val h = handler ?: return
        h.removeCallbacks(scanRunnable)
        val now = SystemClock.elapsedRealtime()
        var next: Long? = null
        for (record in jobs.values) {
            if (record.key in running) continue
            if (record.nextRunElapsed <= now) {
                ensureHandlerLocked()
                handler?.postDelayed(scanRunnable, 0L)
                return
            }
            if (next == null || record.nextRunElapsed < next) next = record.nextRunElapsed
        }
        val target = next ?: return
        h.postDelayed(scanRunnable, (target - now).coerceAtLeast(0L))
    }

    private fun newParams(binder: IBinder, record: JobRecord, overrideDeadline: Boolean): JobParameters {
        val job = record.job
        val extras = job.extras?.let { PersistableBundle(it) } ?: PersistableBundle()
        return paramsCtor.newInstance(
            binder,
            record.namespace,
            job.id,
            extras,
            job.transientExtras,
            job.clipData,
            job.clipGrantFlags,
            overrideDeadline,
            job.isExpedited,
            job.isUserInitiated,
            null,
            null,
            null,
        ) as JobParameters
    }

    private fun copyJob(job: JobInfo): JobInfo {
        val parcel = Parcel.obtain()
        try {
            job.writeToParcel(parcel, 0)
            parcel.setDataPosition(0)
            return jobCreator.createFromParcel(parcel) as JobInfo
        } finally {
            parcel.recycle()
        }
    }

    private fun firstRunElapsed(job: JobInfo, now: Long): Long {
        val deadline = job.maxExecutionDelayMillis
        val latency = job.minLatencyMillis
        val delay = when {
            latency > 0L -> latency
            deadline > 0L -> deadline
            job.isPeriodic -> periodicInterval(job)
            else -> 0L
        }
        return now + delay
    }

    private fun periodicInterval(job: JobInfo): Long =
        job.intervalMillis.takeIf { it > 0L } ?: JobInfo.getMinPeriodMillis()

    private fun backoffDelay(record: JobRecord): Long {
        val job = record.job
        val ceiling = JobInfo.MAX_BACKOFF_DELAY_MILLIS
        val initial = job.initialBackoffMillis.coerceIn(MIN_BACKOFF_MS, ceiling)
        if (job.backoffPolicy == JobInfo.BACKOFF_POLICY_LINEAR) {
            return (initial * record.failures.coerceAtLeast(1).toLong()).coerceAtMost(ceiling)
        }
        var delay = initial
        var step = 1
        while (step < record.failures && delay < ceiling) {
            delay = (delay * 2).coerceAtMost(ceiling)
            step++
        }
        return delay
    }

    private fun constraintBlockReason(job: JobInfo, host: Context): Int {
        if (job.isRequireCharging) {
            val battery = host.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
            if (battery?.isCharging != true) return JobScheduler.PENDING_JOB_REASON_CONSTRAINT_CHARGING
        }
        if (job.isRequireBatteryNotLow) {
            val battery = host.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
            val charging = battery?.isCharging == true
            val capacity = battery?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) ?: -1
            if (!charging && capacity in 1..15) return JobScheduler.PENDING_JOB_REASON_CONSTRAINT_BATTERY_NOT_LOW
        }
        if (job.isRequireDeviceIdle) {
            val power = host.getSystemService(Context.POWER_SERVICE) as? PowerManager
            if (power?.isDeviceIdleMode != true) return JobScheduler.PENDING_JOB_REASON_CONSTRAINT_DEVICE_IDLE
        }
        if (job.isRequireStorageNotLow && !storageOk(host)) {
            return JobScheduler.PENDING_JOB_REASON_CONSTRAINT_STORAGE_NOT_LOW
        }
        if (!networkOk(job, host)) return JobScheduler.PENDING_JOB_REASON_CONSTRAINT_CONNECTIVITY
        return 0
    }

    private fun networkOk(job: JobInfo, host: Context): Boolean {
        val type = job.networkType
        val required = job.requiredNetwork
        if (type == JobInfo.NETWORK_TYPE_NONE && required == null) return true
        val cm = host.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return true
        val network = runCatching { cm.activeNetwork }.getOrNull() ?: return false
        val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull() ?: return false
        if (required != null) {
            val satisfied = runCatching { required.canBeSatisfiedBy(caps) }.getOrDefault(false)
            if (!satisfied) return false
        }
        if (type == JobInfo.NETWORK_TYPE_NONE) return true
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return false
        return when (type) {
            JobInfo.NETWORK_TYPE_UNMETERED -> caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            JobInfo.NETWORK_TYPE_NOT_ROAMING -> caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING)
            JobInfo.NETWORK_TYPE_CELLULAR -> caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
            else -> true
        }
    }

    private fun storageOk(host: Context): Boolean = runCatching {
        val dir = host.filesDir ?: return@runCatching true
        if (!dir.exists()) return@runCatching true
        StatFs(dir.absolutePath).availableBytes > MIN_STORAGE_BYTES
    }.getOrDefault(true)

    private fun keyOf(namespace: String, id: Int): String = "$namespace\u0000$id"

    private fun zeroOf(type: Class<*>?): Any? = when (type) {
        Boolean::class.javaPrimitiveType -> false
        Int::class.javaPrimitiveType -> 0
        Long::class.javaPrimitiveType -> 0L
        else -> null
    }
}