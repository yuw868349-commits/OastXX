package dev.oastxx.engine.pool

/** 进程池和占位组件的命名约定，和 oast-stubgen 生成出来的清单对齐。 */
object PoolLayout {
    const val COUNT = 16
    const val ACTIVITY_COUNT = 2048
    const val SERVICE_COUNT = 512
    const val PROVIDER_COUNT = 128

    private const val PREFIX = ":p"

    fun processSuffix(pool: Int): String {
        require(pool in 0 until COUNT) { "进程池编号不对：$pool" }
        return "$PREFIX$pool"
    }

    fun processName(hostPackage: String, pool: Int): String =
        hostPackage + processSuffix(pool)

    /** 从 `包名:p3` 里抠出池号；不是池进程就返回 null。 */
    fun poolOfProcess(processName: String, hostPackage: String): Int? {
        val prefix = hostPackage + PREFIX
        if (!processName.startsWith(prefix)) return null
        val raw = processName.substring(prefix.length).toIntOrNull() ?: return null
        return raw.takeIf { it in 0 until COUNT }
    }

    /** 同一个槽位的同一个虚拟进程尽量落同一个池，下次启动好复用。 */
    fun preferredPool(slotId: Int, virtualProcess: String): Int {
        val seed = "$slotId:$virtualProcess".hashCode()
        return Math.floorMod(seed, COUNT)
    }

    /**
     * 按槽位挑一个池里的占位 Activity。
     *
     * stubgen 按 i % 16 分进程，所以这里固定 `index % 16 == pool`。
     */
    fun activityStubClass(hostPackage: String, pool: Int, slotId: Int): String {
        require(pool in 0 until COUNT) { "进程池编号不对：$pool" }
        require(slotId in 1..64) { "槽位编号不对：$slotId" }
        val lanes = ACTIVITY_COUNT / COUNT
        val lane = Math.floorMod(slotId - 1, lanes)
        val index = pool + COUNT * lane
        return "$hostPackage.p.a%04d".format(index)
    }

    /**
     * 按槽位和虚拟 Service 的类名挑占位 Service。
     *
     * 同一个池里每个虚拟 Service 尽量落在不同的占位类上，类名哈希进 32 条泳道，
     * 撞车了也不要紧：占位 Service 按虚拟类名分账，只是共用同一个系统实例。
     */
    fun serviceStubClass(hostPackage: String, pool: Int, slotId: Int, className: String): String {
        require(pool in 0 until COUNT) { "进程池编号不对：$pool" }
        require(slotId in 1..64) { "槽位编号不对：$slotId" }
        val lanes = SERVICE_COUNT / COUNT
        val lane = Math.floorMod(className.hashCode(), lanes)
        val index = pool + COUNT * lane
        return "$hostPackage.p.s%04d".format(index)
    }
}
