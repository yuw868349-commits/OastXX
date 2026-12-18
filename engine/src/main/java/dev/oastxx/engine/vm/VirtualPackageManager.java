package dev.oastxx.engine.vm;

import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.content.pm.ResolveInfo;
import android.content.pm.Signature;
import android.content.pm.VersionedPackage;
import android.content.res.Resources;
import android.content.res.XmlResourceParser;
import android.graphics.drawable.Drawable;
import android.os.Process;

/**
 * 虚拟应用眼里的 PackageManager。
 *
 * 绝大多数查询原样转给宿主；问到自己的包时，用启动时带过来的清单信息回答。
 * 等签名伪装、组件表铺开以后，这里再接管更多查询。
 */
final class VirtualPackageManager extends PackageManager {
    private final PackageManager base;
    private final String packageName;
    private final String hostPackage;
    private final String label;
    private final String launchActivity;
    private final String versionName;
    private final long versionCode;
    private final ApplicationInfo appInfo;
    private final ActivityInfo launchInfo;
    private final Resources resources;
    private final Signature[] signatures;
    private final java.util.List<ProviderInfo> providers;

    VirtualPackageManager(
            PackageManager base,
            String packageName,
            String hostPackage,
            String label,
            String launchActivity,
            String versionName,
            long versionCode,
            ApplicationInfo appInfo,
            ActivityInfo launchInfo,
            Resources resources,
            java.util.List<ProviderInfo> providers) {
        this.base = base;
        this.packageName = packageName;
        this.hostPackage = hostPackage;
        this.label = label;
        this.launchActivity = launchActivity;
        this.versionName = versionName;
        this.versionCode = versionCode;
        this.appInfo = appInfo;
        this.launchInfo = launchInfo;
        this.resources = resources;
        this.providers = providers;
        Signature[] found = null;
        try {
            PackageInfo host = base.getPackageInfo(hostPackage, GET_SIGNATURES);
            found = host.signatures;
        } catch (Throwable ignored) {
        }
        this.signatures = found == null ? new Signature[0] : found;
    }

    private boolean isMine(String pkg) {
        return packageName.equals(pkg);
    }

    private PackageInfo virtualPackageInfo() {
        PackageInfo info = new PackageInfo();
        info.packageName = packageName;
        info.versionName = versionName;
        info.setLongVersionCode(versionCode);
        info.versionCode = (int) versionCode;
        info.applicationInfo = new ApplicationInfo(appInfo);
        ActivityInfo[] activities = new ActivityInfo[launchActivity.isEmpty() ? 0 : 1];
        if (!launchActivity.isEmpty()) activities[0] = new ActivityInfo(launchInfo);
        info.activities = activities;
        info.requestedPermissions = new String[0];
        info.signatures = signatures.clone();
        return info;
    }

    private ProviderInfo virtualProvider(String authority) {
        if (authority == null) return null;
        for (ProviderInfo provider : providers) {
            if (provider.authority == null) continue;
            for (String auth : provider.authority.split(";")) {
                if (authority.equals(auth)) return new ProviderInfo(provider);
            }
        }
        return null;
    }

    private ProviderInfo virtualProviderByClass(String className) {
        if (className == null) return null;
        for (ProviderInfo provider : providers) {
            if (className.equals(provider.name)) return new ProviderInfo(provider);
        }
        return null;
    }

    private ActivityInfo virtualActivityInfo(String className) {
        ActivityInfo info = new ActivityInfo(launchInfo);
        if (className != null && !className.isEmpty()) info.name = className;
        info.packageName = packageName;
        info.applicationInfo = new ApplicationInfo(appInfo);
        info.enabled = true;
        info.exported = true;
        return info;
    }

    private ResolveInfo resolveSelf(Intent intent) {
        String clsName = launchActivity;
        ComponentName component = intent.getComponent();
        if (component != null && component.getClassName() != null && !component.getClassName().isEmpty()) {
            clsName = component.getClassName();
        }
        ResolveInfo info = new ResolveInfo();
        info.activityInfo = virtualActivityInfo(clsName);
        info.resolvePackageName = packageName;
        info.isDefault = true;
        return info;
    }

    @Override
    public PackageInfo getPackageInfo(String pkg, int flags) throws NameNotFoundException {
        if (isMine(pkg)) return virtualPackageInfo();
        return base.getPackageInfo(pkg, flags);
    }

    @Override
    public PackageInfo getPackageInfo(String pkg, PackageManager.PackageInfoFlags flags) throws NameNotFoundException {
        return getPackageInfo(pkg, flags == null ? 0 : (int) flags.getValue());
    }

    @Override
    public PackageInfo getPackageInfo(VersionedPackage versioned, int flags) throws NameNotFoundException {
        if (versioned != null && isMine(versioned.getPackageName())) return virtualPackageInfo();
        return base.getPackageInfo(versioned, flags);
    }

    @Override
    public PackageInfo getPackageInfo(VersionedPackage versioned, PackageManager.PackageInfoFlags flags) throws NameNotFoundException {
        return getPackageInfo(versioned, flags == null ? 0 : (int) flags.getValue());
    }

    @Override
    public ApplicationInfo getApplicationInfo(String pkg, int flags) throws NameNotFoundException {
        if (isMine(pkg)) return new ApplicationInfo(appInfo);
        return base.getApplicationInfo(pkg, flags);
    }

    @Override
    public ApplicationInfo getApplicationInfo(String pkg, PackageManager.ApplicationInfoFlags flags) throws NameNotFoundException {
        return getApplicationInfo(pkg, flags == null ? 0 : (int) flags.getValue());
    }

    @Override
    public ActivityInfo getActivityInfo(ComponentName component, int flags) throws NameNotFoundException {
        if (component != null && isMine(component.getPackageName())) {
            return virtualActivityInfo(component.getClassName());
        }
        return base.getActivityInfo(component, flags);
    }

    @Override
    public ActivityInfo getActivityInfo(ComponentName component, PackageManager.ComponentInfoFlags flags) throws NameNotFoundException {
        return getActivityInfo(component, flags == null ? 0 : (int) flags.getValue());
    }

    @Override
    public Intent getLaunchIntentForPackage(String pkg) {
        if (!isMine(pkg) || launchActivity.isEmpty()) return base.getLaunchIntentForPackage(pkg);
        Intent intent = new Intent(Intent.ACTION_MAIN);
        intent.addCategory(Intent.CATEGORY_LAUNCHER);
        intent.setClassName(packageName, launchActivity);
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        return intent;
    }

    @Override
    public ResolveInfo resolveActivity(Intent intent, int flags) {
        if (intent != null) {
            ComponentName component = intent.getComponent();
            if (component != null && isMine(component.getPackageName())) return resolveSelf(intent);
            if (isMine(intent.getPackage())) return resolveSelf(intent);
            if (intent.getSelector() != null) return resolveActivity(intent.getSelector(), flags);
        }
        return base.resolveActivity(intent, flags);
    }

    @Override
    public ResolveInfo resolveActivity(Intent intent, PackageManager.ResolveInfoFlags flags) {
        return resolveActivity(intent, flags == null ? 0 : (int) flags.getValue());
    }

    @Override
    public java.util.List<ResolveInfo> queryIntentActivities(Intent intent, int flags) {
        if (intent != null) {
            ComponentName component = intent.getComponent();
            if (component != null && isMine(component.getPackageName())) {
                return java.util.Collections.singletonList(resolveSelf(intent));
            }
            if (isMine(intent.getPackage())) {
                return java.util.Collections.singletonList(resolveSelf(intent));
            }
            if (intent.getSelector() != null) return queryIntentActivities(intent.getSelector(), flags);
        }
        return base.queryIntentActivities(intent, flags);
    }

    @Override
    public java.util.List<ResolveInfo> queryIntentActivities(Intent intent, PackageManager.ResolveInfoFlags flags) {
        return queryIntentActivities(intent, flags == null ? 0 : (int) flags.getValue());
    }

    @Override
    public CharSequence getApplicationLabel(ApplicationInfo info) {
        if (info != null && isMine(info.packageName)) return label;
        return base.getApplicationLabel(info);
    }

    @Override
    public Resources getResourcesForApplication(ApplicationInfo app) throws NameNotFoundException {
        if (app != null && isMine(app.packageName)) return resources;
        return base.getResourcesForApplication(app);
    }

    @Override
    public Resources getResourcesForApplication(ApplicationInfo app, android.content.res.Configuration config) throws NameNotFoundException {
        if (app != null && isMine(app.packageName)) return resources;
        return base.getResourcesForApplication(app, config);
    }

    @Override
    public Resources getResourcesForApplication(String pkg) throws NameNotFoundException {
        if (isMine(pkg)) return resources;
        return base.getResourcesForApplication(pkg);
    }

    @Override
    public Resources getResourcesForActivity(ComponentName activity) throws NameNotFoundException {
        if (activity != null && isMine(activity.getPackageName())) return resources;
        return base.getResourcesForActivity(activity);
    }

    @Override
    public CharSequence getText(String pkg, int resId, ApplicationInfo info) {
        if (isMine(pkg)) {
            if (resId != 0) {
                try {
                    return resources.getText(resId);
                } catch (Throwable ignored) {
                }
            }
            return label;
        }
        return base.getText(pkg, resId, info);
    }

    @Override
    public Drawable getDrawable(String pkg, int resId, ApplicationInfo info) {
        if (isMine(pkg)) {
            if (resId != 0) {
                try {
                    return resources.getDrawable(resId, null);
                } catch (Throwable ignored) {
                }
            }
            return base.getDefaultActivityIcon();
        }
        return base.getDrawable(pkg, resId, info);
    }

    @Override
    public XmlResourceParser getXml(String pkg, int resId, ApplicationInfo info) {
        if (isMine(pkg)) return resources.getXml(resId);
        return base.getXml(pkg, resId, info);
    }

    @Override
    public Drawable getActivityIcon(ComponentName component) throws NameNotFoundException {
        if (component != null && isMine(component.getPackageName())) return base.getDefaultActivityIcon();
        return base.getActivityIcon(component);
    }

    @Override
    public Drawable getActivityIcon(Intent intent) throws NameNotFoundException {
        if (intent != null) {
            ComponentName component = intent.getComponent();
            if (component != null && isMine(component.getPackageName())) return base.getDefaultActivityIcon();
            if (isMine(intent.getPackage())) return base.getDefaultActivityIcon();
        }
        return base.getActivityIcon(intent);
    }

    @Override
    public Drawable getApplicationIcon(ApplicationInfo info) {
        if (info != null && isMine(info.packageName)) return base.getDefaultActivityIcon();
        return base.getApplicationIcon(info);
    }

    @Override
    public Drawable getApplicationIcon(String pkg) throws NameNotFoundException {
        if (isMine(pkg)) return base.getDefaultActivityIcon();
        return base.getApplicationIcon(pkg);
    }

    @Override
    public int getPackageUid(String pkg, int flags) throws NameNotFoundException {
        if (isMine(pkg)) return Process.myUid();
        return base.getPackageUid(pkg, flags);
    }

    @Override
    public int[] getPackageGids(String pkg) throws NameNotFoundException {
        if (isMine(pkg)) return new int[0];
        return base.getPackageGids(pkg);
    }

    @Override
    public int[] getPackageGids(String pkg, int flags) throws NameNotFoundException {
        if (isMine(pkg)) return new int[0];
        return base.getPackageGids(pkg, flags);
    }

    @Override
    public void addPackageToPreferred(java.lang.String arg0) {
        base.addPackageToPreferred(arg0);
    }

    @Override
    public boolean addPermission(android.content.pm.PermissionInfo arg0) {
        return base.addPermission(arg0);
    }

    @Override
    public boolean addPermissionAsync(android.content.pm.PermissionInfo arg0) {
        return base.addPermissionAsync(arg0);
    }

    @Override
    public void addPreferredActivity(android.content.IntentFilter arg0, int arg1, android.content.ComponentName[] arg2, android.content.ComponentName arg3) {
        base.addPreferredActivity(arg0, arg1, arg2, arg3);
    }

    @Override
    public boolean canRequestPackageInstalls() {
        return base.canRequestPackageInstalls();
    }

    @Override
    public java.lang.String[] canonicalToCurrentPackageNames(java.lang.String[] arg0) {
        return base.canonicalToCurrentPackageNames(arg0);
    }

    @Override
    public int checkPermission(java.lang.String arg0, java.lang.String arg1) {
        return base.checkPermission(arg0, arg1);
    }

    @Override
    public int checkSignatures(int arg0, int arg1) {
        return base.checkSignatures(arg0, arg1);
    }

    @Override
    public int checkSignatures(java.lang.String arg0, java.lang.String arg1) {
        return base.checkSignatures(arg0, arg1);
    }

    @Override
    public void clearInstantAppCookie() {
        base.clearInstantAppCookie();
    }

    @Override
    public void clearPackagePreferredActivities(java.lang.String arg0) {
        base.clearPackagePreferredActivities(arg0);
    }

    @Override
    public java.lang.String[] currentToCanonicalPackageNames(java.lang.String[] arg0) {
        return base.currentToCanonicalPackageNames(arg0);
    }

    @Override
    public void extendVerificationTimeout(int arg0, int arg1, long arg2) {
        base.extendVerificationTimeout(arg0, arg1, arg2);
    }

    @Override
    public android.graphics.drawable.Drawable getActivityBanner(android.content.ComponentName arg0) throws android.content.pm.PackageManager.NameNotFoundException {
        return base.getActivityBanner(arg0);
    }

    @Override
    public android.graphics.drawable.Drawable getActivityBanner(android.content.Intent arg0) throws android.content.pm.PackageManager.NameNotFoundException {
        return base.getActivityBanner(arg0);
    }

    @Override
    public android.graphics.drawable.Drawable getActivityLogo(android.content.ComponentName arg0) throws android.content.pm.PackageManager.NameNotFoundException {
        return base.getActivityLogo(arg0);
    }

    @Override
    public android.graphics.drawable.Drawable getActivityLogo(android.content.Intent arg0) throws android.content.pm.PackageManager.NameNotFoundException {
        return base.getActivityLogo(arg0);
    }

    @Override
    public java.util.List<android.content.pm.PermissionGroupInfo> getAllPermissionGroups(int arg0) {
        return base.getAllPermissionGroups(arg0);
    }

    @Override
    public android.graphics.drawable.Drawable getApplicationBanner(android.content.pm.ApplicationInfo arg0) {
        return base.getApplicationBanner(arg0);
    }

    @Override
    public android.graphics.drawable.Drawable getApplicationBanner(java.lang.String arg0) throws android.content.pm.PackageManager.NameNotFoundException {
        return base.getApplicationBanner(arg0);
    }

    @Override
    public int getApplicationEnabledSetting(java.lang.String arg0) {
        return base.getApplicationEnabledSetting(arg0);
    }

    @Override
    public android.graphics.drawable.Drawable getApplicationLogo(android.content.pm.ApplicationInfo arg0) {
        return base.getApplicationLogo(arg0);
    }

    @Override
    public android.graphics.drawable.Drawable getApplicationLogo(java.lang.String arg0) throws android.content.pm.PackageManager.NameNotFoundException {
        return base.getApplicationLogo(arg0);
    }

    @Override
    public android.content.pm.ChangedPackages getChangedPackages(int arg0) {
        return base.getChangedPackages(arg0);
    }

    @Override
    public int getComponentEnabledSetting(android.content.ComponentName arg0) {
        return base.getComponentEnabledSetting(arg0);
    }

    @Override
    public android.graphics.drawable.Drawable getDefaultActivityIcon() {
        return base.getDefaultActivityIcon();
    }

    @Override
    public java.util.List<android.content.pm.ApplicationInfo> getInstalledApplications(int arg0) {
        return base.getInstalledApplications(arg0);
    }

    @Override
    public java.util.List<android.content.pm.PackageInfo> getInstalledPackages(int arg0) {
        return base.getInstalledPackages(arg0);
    }

    @Override
    public java.lang.String getInstallerPackageName(java.lang.String arg0) {
        return base.getInstallerPackageName(arg0);
    }

    @Override
    public byte[] getInstantAppCookie() {
        return base.getInstantAppCookie();
    }

    @Override
    public int getInstantAppCookieMaxBytes() {
        return base.getInstantAppCookieMaxBytes();
    }

    @Override
    public android.content.pm.InstrumentationInfo getInstrumentationInfo(android.content.ComponentName arg0, int arg1) throws android.content.pm.PackageManager.NameNotFoundException {
        return base.getInstrumentationInfo(arg0, arg1);
    }

    @Override
    public android.content.Intent getLeanbackLaunchIntentForPackage(java.lang.String arg0) {
        return base.getLeanbackLaunchIntentForPackage(arg0);
    }

    @Override
    public java.lang.String getNameForUid(int arg0) {
        return base.getNameForUid(arg0);
    }

    @Override
    public android.content.pm.PackageInstaller getPackageInstaller() {
        return base.getPackageInstaller();
    }

    @Override
    public java.lang.String[] getPackagesForUid(int arg0) {
        return base.getPackagesForUid(arg0);
    }

    @Override
    public java.util.List<android.content.pm.PackageInfo> getPackagesHoldingPermissions(java.lang.String[] arg0, int arg1) {
        return base.getPackagesHoldingPermissions(arg0, arg1);
    }

    @Override
    public android.content.pm.PermissionGroupInfo getPermissionGroupInfo(java.lang.String arg0, int arg1) throws android.content.pm.PackageManager.NameNotFoundException {
        return base.getPermissionGroupInfo(arg0, arg1);
    }

    @Override
    public android.content.pm.PermissionInfo getPermissionInfo(java.lang.String arg0, int arg1) throws android.content.pm.PackageManager.NameNotFoundException {
        return base.getPermissionInfo(arg0, arg1);
    }

    @Override
    public int getPreferredActivities(java.util.List<android.content.IntentFilter> arg0, java.util.List<android.content.ComponentName> arg1, java.lang.String arg2) {
        return base.getPreferredActivities(arg0, arg1, arg2);
    }

    @Override
    public java.util.List<android.content.pm.PackageInfo> getPreferredPackages(int arg0) {
        return base.getPreferredPackages(arg0);
    }

    @Override
    public android.content.pm.ProviderInfo getProviderInfo(android.content.ComponentName arg0, int arg1) throws android.content.pm.PackageManager.NameNotFoundException {
        if (arg0 != null && isMine(arg0.getPackageName())) {
            ProviderInfo own = virtualProviderByClass(arg0.getClassName());
            if (own != null) return own;
            throw new android.content.pm.PackageManager.NameNotFoundException(arg0.getPackageName());
        }
        return base.getProviderInfo(arg0, arg1);
    }

    @Override
    public android.content.pm.ProviderInfo getProviderInfo(android.content.ComponentName arg0, PackageManager.ComponentInfoFlags arg1) throws android.content.pm.PackageManager.NameNotFoundException {
        return getProviderInfo(arg0, arg1 == null ? 0 : (int) arg1.getValue());
    }

    @Override
    public android.content.pm.ActivityInfo getReceiverInfo(android.content.ComponentName arg0, int arg1) throws android.content.pm.PackageManager.NameNotFoundException {
        if (arg0 != null && isMine(arg0.getPackageName())) {
            return virtualActivityInfo(arg0.getClassName());
        }
        return base.getReceiverInfo(arg0, arg1);
    }

    @Override
    public android.content.pm.ActivityInfo getReceiverInfo(android.content.ComponentName arg0, PackageManager.ComponentInfoFlags arg1) throws android.content.pm.PackageManager.NameNotFoundException {
        return getReceiverInfo(arg0, arg1 == null ? 0 : (int) arg1.getValue());
    }

    @Override
    public android.content.pm.ServiceInfo getServiceInfo(android.content.ComponentName arg0, int arg1) throws android.content.pm.PackageManager.NameNotFoundException {
        if (arg0 != null && isMine(arg0.getPackageName())) {
            throw new android.content.pm.PackageManager.NameNotFoundException(arg0.getPackageName());
        }
        return base.getServiceInfo(arg0, arg1);
    }

    @Override
    public android.content.pm.ServiceInfo getServiceInfo(android.content.ComponentName arg0, PackageManager.ComponentInfoFlags arg1) throws android.content.pm.PackageManager.NameNotFoundException {
        return getServiceInfo(arg0, arg1 == null ? 0 : (int) arg1.getValue());
    }

    @Override
    public java.util.List<android.content.pm.SharedLibraryInfo> getSharedLibraries(int arg0) {
        return base.getSharedLibraries(arg0);
    }

    @Override
    public android.content.pm.FeatureInfo[] getSystemAvailableFeatures() {
        return base.getSystemAvailableFeatures();
    }

    @Override
    public java.lang.String[] getSystemSharedLibraryNames() {
        return base.getSystemSharedLibraryNames();
    }

    @Override
    public android.graphics.drawable.Drawable getUserBadgedDrawableForDensity(android.graphics.drawable.Drawable arg0, android.os.UserHandle arg1, android.graphics.Rect arg2, int arg3) {
        return base.getUserBadgedDrawableForDensity(arg0, arg1, arg2, arg3);
    }

    @Override
    public android.graphics.drawable.Drawable getUserBadgedIcon(android.graphics.drawable.Drawable arg0, android.os.UserHandle arg1) {
        return base.getUserBadgedIcon(arg0, arg1);
    }

    @Override
    public java.lang.CharSequence getUserBadgedLabel(java.lang.CharSequence arg0, android.os.UserHandle arg1) {
        return base.getUserBadgedLabel(arg0, arg1);
    }

    @Override
    public boolean hasSystemFeature(java.lang.String arg0) {
        return base.hasSystemFeature(arg0);
    }

    @Override
    public boolean hasSystemFeature(java.lang.String arg0, int arg1) {
        return base.hasSystemFeature(arg0, arg1);
    }

    @Override
    public boolean isInstantApp() {
        return base.isInstantApp();
    }

    @Override
    public boolean isInstantApp(java.lang.String arg0) {
        return base.isInstantApp(arg0);
    }

    @Override
    public boolean isPermissionRevokedByPolicy(java.lang.String arg0, java.lang.String arg1) {
        return base.isPermissionRevokedByPolicy(arg0, arg1);
    }

    @Override
    public boolean isSafeMode() {
        return base.isSafeMode();
    }

    @Override
    public java.util.List<android.content.pm.ResolveInfo> queryBroadcastReceivers(android.content.Intent arg0, int arg1) {
        return base.queryBroadcastReceivers(arg0, arg1);
    }

    @Override
    public java.util.List<android.content.pm.ProviderInfo> queryContentProviders(java.lang.String arg0, int arg1, int arg2) {
        java.util.List<ProviderInfo> found = base.queryContentProviders(arg0, arg1, arg2);
        if (arg1 != Process.myUid() && !packageName.equals(arg0)) return found;
        java.util.ArrayList<ProviderInfo> all = new java.util.ArrayList<>(
                providers.size() + (found == null ? 0 : found.size()));
        if (found != null) {
            for (ProviderInfo provider : found) {
                if (!isMine(provider.packageName)) all.add(provider);
            }
        }
        for (ProviderInfo provider : providers) all.add(new ProviderInfo(provider));
        return all;
    }

    @Override
    public java.util.List<android.content.pm.InstrumentationInfo> queryInstrumentation(java.lang.String arg0, int arg1) {
        return base.queryInstrumentation(arg0, arg1);
    }

    @Override
    public java.util.List<android.content.pm.ResolveInfo> queryIntentActivityOptions(android.content.ComponentName arg0, android.content.Intent[] arg1, android.content.Intent arg2, int arg3) {
        return base.queryIntentActivityOptions(arg0, arg1, arg2, arg3);
    }

    @Override
    public java.util.List<android.content.pm.ResolveInfo> queryIntentContentProviders(android.content.Intent arg0, int arg1) {
        return base.queryIntentContentProviders(arg0, arg1);
    }

    @Override
    public java.util.List<android.content.pm.ResolveInfo> queryIntentServices(android.content.Intent arg0, int arg1) {
        return base.queryIntentServices(arg0, arg1);
    }

    @Override
    public java.util.List<android.content.pm.PermissionInfo> queryPermissionsByGroup(java.lang.String arg0, int arg1) throws android.content.pm.PackageManager.NameNotFoundException {
        return base.queryPermissionsByGroup(arg0, arg1);
    }

    @Override
    public void removePackageFromPreferred(java.lang.String arg0) {
        base.removePackageFromPreferred(arg0);
    }

    @Override
    public void removePermission(java.lang.String arg0) {
        base.removePermission(arg0);
    }

    @Override
    public android.content.pm.ProviderInfo resolveContentProvider(java.lang.String arg0, int arg1) {
        ProviderInfo own = virtualProvider(arg0);
        if (own != null) return own;
        return base.resolveContentProvider(arg0, arg1);
    }

    @Override
    public android.content.pm.ResolveInfo resolveService(android.content.Intent arg0, int arg1) {
        return base.resolveService(arg0, arg1);
    }

    @Override
    public void setApplicationCategoryHint(java.lang.String arg0, int arg1) {
        base.setApplicationCategoryHint(arg0, arg1);
    }

    @Override
    public void setApplicationEnabledSetting(java.lang.String arg0, int arg1, int arg2) {
        base.setApplicationEnabledSetting(arg0, arg1, arg2);
    }

    @Override
    public void setComponentEnabledSetting(android.content.ComponentName arg0, int arg1, int arg2) {
        base.setComponentEnabledSetting(arg0, arg1, arg2);
    }

    @Override
    public void setInstallerPackageName(java.lang.String arg0, java.lang.String arg1) {
        base.setInstallerPackageName(arg0, arg1);
    }

    @Override
    public void updateInstantAppCookie(byte[] arg0) {
        base.updateInstantAppCookie(arg0);
    }

    @Override
    public void verifyPendingInstall(int arg0, int arg1) {
        base.verifyPendingInstall(arg0, arg1);
    }

}
