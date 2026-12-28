// SPDX-License-Identifier: GPL-2.0-only
#include <linux/atomic.h>
#include <linux/bitmap.h>
#include <linux/bug.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/kstrtox.h>
#include <linux/magic.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/reboot.h>
#include <linux/rom_hide.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>

#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
#define ROM_HIDE_LOGI(fmt, ...) pr_info("rom_hide: " fmt, ##__VA_ARGS__)
#define ROM_HIDE_LOGE(fmt, ...) pr_err("rom_hide: " fmt, ##__VA_ARGS__)
#else
#define ROM_HIDE_LOGI(fmt, ...) no_printk(fmt, ##__VA_ARGS__)
#define ROM_HIDE_LOGE(fmt, ...) no_printk(fmt, ##__VA_ARGS__)
#endif

#if defined(CONFIG_KSU_SUSFS_SUS_PATH) || \
	defined(CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER)
extern struct cred *ksu_cred;
extern bool ksu_boot_completed __read_mostly;
static atomic_t rom_hide_shutting_down = ATOMIC_INIT(0);
#endif

#ifdef CONFIG_KSU_SUSFS_SUS_PATH
#define ROM_HIDE_FUSE_SUPER_MAGIC 0x65735546

/*
 * Static Group A custom-ROM paths hidden from app UIDs (>= 10000) via the
 * independent AS_FLAGS_ROM_HIDE bit. Never touches sus_path_uid_filter_bitmap
 * or SUSFS ioctl ABI, so KSU modules (susfs4ksu, NoMount, etc.) cannot collide.
 * Group B framework files (org.lineageos.platform-res.apk / .jar) and ROM APK
 * directories live in rom_hide_untrusted_paths[] below so authorized platform
 * apps and self-owned ROM apps keep access.
 * Never add *_property_contexts (required by bionic init) or
 * /data/bliss_updates (used by BlissUpdater at UID >= 10000).
 */
static const char *const rom_hide_paths[] = {
	"/system/addon.d",
	"/system/bin/backuptool_ab.sh",
	"/system/bin/backuptool_ab.functions",
	"/system/bin/backuptool_postinstall.sh",
	"/system_ext/bin/adb_root",
	"/system_ext/etc/init/adb_root.rc",
	"/data/adbroot",
	"/product/etc/permissions/org.lineageos.android.xml",
	"/product/etc/permissions/org.lineageos.globalactions.xml",
	"/product/etc/permissions/org.lineageos.hardware.xml",
	"/product/etc/permissions/org.lineageos.health.xml",
	"/product/etc/permissions/org.lineageos.livedisplay.xml",
	"/product/etc/permissions/org.lineageos.profiles.xml",
	"/product/etc/permissions/org.lineageos.settings.xml",
	"/product/etc/permissions/org.lineageos.trust.xml",
	"/product/etc/vintf/compatibility_matrix.lineage.xml",
	"/system_ext/etc/selinux/system_ext_sepolicy.cil",
	"/vendor/etc/selinux/vendor_sepolicy.cil",
	"/vendor/etc/selinux/vendor_file_contexts",
	"/vendor/etc/selinux/vendor_hwservice_contexts",
	"/product/etc/sysconfig/bliss-sysconfig.xml",
	"/product/etc/sysconfig/bliss-component-overrides.xml",
	"/product/etc/sysconfig/hidden-api-whitelist-org.lineageos.euicc.xml",
	"/product/etc/sysconfig/initial-package-stopped-states-org.lineageos.aperture.xml",
	"/product/etc/sysconfig/initial-package-stopped-states-org.lineageos.etar.xml",
	"/product/etc/sysconfig/initial-package-stopped-states-org.lineageos.glimpse.xml",
	"/product/etc/sysconfig/initial-package-stopped-states-org.lineageos.jelly.xml",
	"/product/etc/sysconfig/initial-package-stopped-states-org.lineageos.twelve.xml",
	"/product/etc/sysconfig/org.lineageos.etar.allowlist.xml",
	"/product/etc/sysconfig/preinstalled-packages-org.lineageos.aperture.xml",
	"/product/etc/sysconfig/preinstalled-packages-org.lineageos.etar.xml",
	"/product/etc/sysconfig/preinstalled-packages-org.lineageos.glimpse.xml",
	"/product/etc/sysconfig/preinstalled-packages-org.lineageos.jelly.xml",
	"/product/etc/sysconfig/preinstalled-packages-org.lineageos.twelve.xml",
	"/product/overlay/LineageParts__bliss_astonc__auto_generated_rro_product.apk",
	"/product/overlay/LineageSettingsProvider__bliss_astonc__auto_generated_rro_product.apk",
	"/vendor/bin/hw/android.hardware.power-service.lineage-libperfmgr",
	"/vendor/bin/hw/vendor.lineage.health-service.default",
	"/vendor/bin/hw/vendor.lineage.livedisplay-service.oplus",
	"/vendor/bin/hw/vendor.lineage.touch-service.oplus",
	"/vendor/etc/init/android.hardware.power-service.lineage-libperfmgr.rc",
	"/vendor/etc/init/vendor.lineage.health-service.default.rc",
	"/vendor/etc/init/vendor.lineage.livedisplay-service.oplus.rc",
	"/vendor/etc/init/vendor.lineage.touch-service.oplus.rc",
	"/vendor/etc/vintf/manifest/android.hardware.power-service.lineage.xml",
	"/vendor/etc/vintf/manifest/vendor.lineage.health-service.default.xml",
	"/vendor/etc/vintf/manifest/vendor.lineage.livedisplay-service.oplus-af.xml",
	"/vendor/etc/vintf/manifest/vendor.lineage.livedisplay-service.oplus-pa.xml",
	"/vendor/etc/vintf/manifest/vendor.lineage.touch-service.oplus-htpr.xml",
	"/vendor/etc/vintf/manifest/vendor.lineage.touch-service.oplus-tg.xml",
	"/vendor/lib64/vendor.lineage.health-V2-ndk.so",
	"/vendor/lib64/vendor.lineage.livedisplay-V1-ndk.so",
	"/vendor/lib64/vendor.lineage.touch-V1-ndk.so",
	"/system_ext/etc/selinux/system_ext_file_contexts",
	"/system_ext/etc/selinux/system_ext_service_contexts",
	"/system_ext/etc/selinux/system_ext_seapp_contexts",
	"/vendor/etc/selinux/vendor_service_contexts",
	"/vendor/etc/selinux/plat_pub_versioned.cil",
	"/product/etc/selinux/product_sepolicy.cil",
	"/odm/etc/selinux/precompiled_sepolicy",
};

/*
 * Static Group B overlay, framework, and ROM APK paths needed by authorized
 * platform/system apps (e.g. SystemUI) or self-owned ROM apps running in
 * untrusted_app (e.g. Aperture, Etar, Glimpse, Jelly, Twelve, Recorder).
 * Hidden only from non-ROM untrusted/isolated/sandbox/gms/mediaprovider/
 * child-zygote domains via AS_FLAGS_ROM_HIDE_UNTRUSTED +
 * !rom_hide_is_self_rom_app(uid). Excludes /product/app/Camelot (uses
 * isolatedProcess="true") and /product/app/ThemesStub (stock AOSP package).
 */
static const char *const rom_hide_untrusted_paths[] = {
	"/vendor/overlay/org.lineageos.platform-res__bliss_astonc__auto_generated_rro_vendor.apk",
	"/system_ext/overlay/LineageFrameworksOverlay.apk",
	"/product/overlay/LineageBlackTheme",
	"/product/overlay/LineageBlackTheme/LineageBlackTheme.apk",
	"/system/framework/org.lineageos.platform.jar",
	"/system/framework/org.lineageos.platform-res.apk",
	"/system/framework/oat/arm64/org.lineageos.platform.odex",
	"/system/framework/oat/arm64/org.lineageos.platform.vdex",
	"/product/overlay/ApertureFrameworksBaseOverlay.apk",
	"/product/overlay/GlimpseFrameworksBaseOverlay.apk",
	"/product/app/Aperture",
	"/product/app/ApertureLensLauncher",
	"/product/app/Backgrounds",
	"/product/app/Canvas",
	"/product/app/Etar",
	"/product/app/Glimpse",
	"/product/app/Jelly",
	"/product/app/Recorder",
	"/product/app/Twelve",
	"/product/priv-app/AboutBliss",
	"/product/priv-app/EuiccPolicy",
	"/product/priv-app/Neuron",
	"/system_ext/app/KeyHandler",
	"/system_ext/app/OmniJaws",
	"/system_ext/app/Profiles",
	"/system_ext/app/SimpleSettingsConfig",
	"/system_ext/app/UdfpsAnimations",
	"/system_ext/app/UdfpsIcons",
	"/system_ext/priv-app/AudioFX",
	"/system_ext/priv-app/BlissSetupWizard",
	"/system_ext/priv-app/BlissUpdater",
	"/system_ext/priv-app/GameSpace",
	"/system_ext/priv-app/LineageParts",
	"/system_ext/priv-app/LineageSettingsProvider",
	"/system_ext/priv-app/LMOFreeform",
	"/system_ext/priv-app/LMOFreeformSidebar",
	"/system_ext/priv-app/OplusEsimSwitcher",
	"/system_ext/priv-app/OPlusExtras",
	"/system_ext/priv-app/Seedvault",
	"/system_ext/priv-app/SimpleDeviceConfig",
};

static struct inode *rom_hide_pinned[ARRAY_SIZE(rom_hide_paths)];
static struct inode *rom_hide_untrusted_pinned[ARRAY_SIZE(rom_hide_untrusted_paths)];
static DEFINE_MUTEX(rom_hide_mutex);
/* 0 = unmarked, 1 = 5s fallback marked, 2 = final post-boot_completed mark done */
static atomic_t rom_hide_paths_state = ATOMIC_INIT(0);
static atomic_t rom_hide_unpinned_running = ATOMIC_INIT(0);
static bool rom_hide_unpinned_armed;
static unsigned long rom_hide_next_unpinned_jiffies;

static int rom_hide_mark_array(const char *const *paths, struct inode **pinned,
			       size_t count, int flag_bit,
			       struct inode **to_put, size_t *put_count)
{
	size_t i;
	int marked = 0;

	for (i = 0; i < count; i++) {
		struct path path;
		struct inode *inode;

		if (kern_path(paths[i], LOOKUP_FOLLOW, &path))
			continue;

		inode = d_backing_inode(path.dentry);
		if (inode && inode->i_mapping) {
			const bool pin_inode =
				strncmp(paths[i], "/data/", 6) != 0 &&
				inode->i_sb &&
				(inode->i_sb->s_flags & SB_RDONLY) &&
				inode->i_sb->s_magic != OVERLAYFS_SUPER_MAGIC &&
				inode->i_sb->s_magic != TMPFS_MAGIC &&
				inode->i_sb->s_magic != ROM_HIDE_FUSE_SUPER_MAGIC;

			if (pin_inode && pinned[i] != inode &&
			    (to_put || !pinned[i])) {
				struct inode *grabbed = igrab(inode);

				if (grabbed) {
					if (pinned[i])
						to_put[(*put_count)++] = pinned[i];
					pinned[i] = grabbed;
				}
			}
			set_bit(flag_bit, &inode->i_mapping->flags);
			marked++;
		}
		path_put(&path);
	}

	return marked;
}

static void rom_hide_mark_all_paths(bool use_ksu_cred)
{
	const struct cred *cred = use_ksu_cred ? READ_ONCE(ksu_cred) : NULL;
	const struct cred *saved = NULL;
	struct inode **to_put;
	struct inode **to_put_untrusted;
	size_t i, put_count = 0, put_untrusted_count = 0;
	int marked = 0, marked_untrusted = 0;
	bool skipped = false;

	to_put = kcalloc(ARRAY_SIZE(rom_hide_paths), sizeof(*to_put), GFP_KERNEL);
	to_put_untrusted = kcalloc(ARRAY_SIZE(rom_hide_untrusted_paths),
				   sizeof(*to_put_untrusted), GFP_KERNEL);

	if (cred)
		saved = override_creds(cred);

	mutex_lock(&rom_hide_mutex);
	if (atomic_read(&rom_hide_shutting_down)) {
		skipped = true;
	} else {
		marked = rom_hide_mark_array(rom_hide_paths, rom_hide_pinned,
					     ARRAY_SIZE(rom_hide_paths),
					     AS_FLAGS_ROM_HIDE,
					     to_put, &put_count);
		marked_untrusted = rom_hide_mark_array(rom_hide_untrusted_paths,
						       rom_hide_untrusted_pinned,
						       ARRAY_SIZE(rom_hide_untrusted_paths),
						       AS_FLAGS_ROM_HIDE_UNTRUSTED,
						       to_put_untrusted,
						       &put_untrusted_count);
	}
	mutex_unlock(&rom_hide_mutex);

	if (saved)
		revert_creds(saved);

	for (i = 0; i < put_count; i++)
		iput(to_put[i]);
	for (i = 0; i < put_untrusted_count; i++)
		iput(to_put_untrusted[i]);
	kfree(to_put);
	kfree(to_put_untrusted);

	if (!skipped)
		ROM_HIDE_LOGI("marked %d/%zu static paths, %d/%zu untrusted-only paths\n",
			      marked, ARRAY_SIZE(rom_hide_paths),
			      marked_untrusted, ARRAY_SIZE(rom_hide_untrusted_paths));
}

static void rom_hide_remark_unpinned_paths(void)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(rom_hide_paths); i++) {
		struct path path;
		struct inode *inode;

		if (strncmp(rom_hide_paths[i], "/data/", 6) != 0)
			continue;
		if (kern_path(rom_hide_paths[i], LOOKUP_FOLLOW, &path))
			continue;

		inode = d_backing_inode(path.dentry);
		if (inode && inode->i_mapping)
			set_bit(AS_FLAGS_ROM_HIDE, &inode->i_mapping->flags);
		path_put(&path);
	}
}

static void rom_hide_try_remark_unpinned_paths(void)
{
	const struct cred *cred;
	const struct cred *saved;

	if (atomic_read(&rom_hide_shutting_down))
		return;
	if (READ_ONCE(rom_hide_unpinned_armed)) {
		smp_rmb();
		if (time_before(jiffies, READ_ONCE(rom_hide_next_unpinned_jiffies)))
			return;
	}

	cred = READ_ONCE(ksu_cred);
	if (!cred)
		return;

	if (atomic_cmpxchg(&rom_hide_unpinned_running, 0, 1) != 0)
		return;

	saved = override_creds(cred);
	rom_hide_remark_unpinned_paths();
	revert_creds(saved);

	WRITE_ONCE(rom_hide_next_unpinned_jiffies, jiffies + 5 * HZ);
	smp_wmb();
	WRITE_ONCE(rom_hide_unpinned_armed, true);
	atomic_set(&rom_hide_unpinned_running, 0);
}
#endif /* CONFIG_KSU_SUSFS_SUS_PATH */

#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
#define ROM_HIDE_UID_MIN 10000
#define ROM_HIDE_UID_MAX 19999
#define ROM_HIDE_UID_NUM (ROM_HIDE_UID_MAX - ROM_HIDE_UID_MIN + 1)
#define ROM_HIDE_UID_BITMAP_LEN BITS_TO_LONGS(ROM_HIDE_UID_NUM)

struct rom_hide_uid_bitmap {
	struct rcu_head rcu;
	unsigned long bits[ROM_HIDE_UID_BITMAP_LEN];
};

static struct rom_hide_uid_bitmap __rcu *rom_hide_priority_uid_bitmap;
static DEFINE_MUTEX(rom_hide_priority_uid_mutex);
static atomic_t rom_hide_priority_ready = ATOMIC_INIT(0);
static atomic_t rom_hide_priority_refreshing = ATOMIC_INIT(0);
static bool rom_hide_retry_armed;
static unsigned long rom_hide_next_retry_jiffies;

static bool rom_hide_is_rom_pkg(const char *pkg)
{
	if (!pkg || !*pkg)
		return false;

	return strstarts(pkg, "org.lineageos.") ||
	       !strcmp(pkg, "lineageos.platform") ||
	       strstarts(pkg, "lineageos.platform.") ||
	       strstarts(pkg, "org.blissroms.") ||
	       !strcmp(pkg, "android.overlay.lineage") ||
	       !strcmp(pkg, "org.protonaosp.deviceconfig") ||
	       !strcmp(pkg, "org.omnirom.omnijaws") ||
	       !strcmp(pkg, "io.chaldeaprjkt.gamespace") ||
	       !strcmp(pkg, "com.google.android.apps.googlecamera.fishfood") ||
	       !strcmp(pkg, "com.stevesoltys.seedvault");
}

/*
 * Parse /data/system/packages.list and atomically publish the hidden ROM app
 * UID bitmap. Caller must already hold credentials permitted to read the file
 * (e.g. u:r:ksu:s0 via override_creds() or susfs_switch_to_ksu_domain()).
 * Returns 0 on success or a negative errno on transient/I/O failure so callers
 * can retry on subsequent boot_completed hooks.
 */
int rom_hide_refresh_priority_uids(void)
{
	struct rom_hide_uid_bitmap *new_bitmap = NULL;
	struct rom_hide_uid_bitmap *old_bitmap = NULL;
	unsigned long *non_rom_bits = NULL;
	struct file *fp = NULL;
	char *buf = NULL;
	char *line, *tmp, *p;
	char *pkg_name, *uid_str;
	loff_t pos = 0;
	loff_t file_size;
	size_t size, total = 0;
	ssize_t nread;
	char extra;
	int count = 0;
	int ret = 0;

	mutex_lock(&rom_hide_priority_uid_mutex);

	fp = filp_open("/data/system/packages.list", O_RDONLY | O_NOATIME, 0);
	if (IS_ERR(fp)) {
		ret = PTR_ERR(fp);
		ROM_HIDE_LOGE("priority_uid: failed to open packages.list: %d\n",
			      ret);
		goto out_unlock;
	}

	file_size = i_size_read(file_inode(fp));
	if (file_size <= 0 || file_size > (4 * 1024 * 1024)) {
		ret = -EINVAL;
		goto out_close;
	}
	size = (size_t)file_size;

	buf = vmalloc(size + 1);
	if (!buf) {
		ret = -ENOMEM;
		goto out_close;
	}

	while (total < size) {
		nread = kernel_read(fp, buf + total, size - total, &pos);
		if (nread < 0) {
			ret = (int)nread;
			goto out_free_buf;
		}
		if (nread == 0)
			break;
		total += (size_t)nread;
	}
	if (total != size) {
		ret = -EAGAIN;
		goto out_free_buf;
	}
	nread = kernel_read(fp, &extra, 1, &pos);
	if (nread != 0) {
		ret = nread < 0 ? (int)nread : -EAGAIN;
		goto out_free_buf;
	}
	buf[total] = '\0';

	filp_close(fp, NULL);
	fp = NULL;

	new_bitmap = kzalloc(sizeof(*new_bitmap), GFP_KERNEL);
	if (!new_bitmap) {
		ret = -ENOMEM;
		goto out_free_buf;
	}

	non_rom_bits = bitmap_zalloc(ROM_HIDE_UID_NUM, GFP_KERNEL);
	if (!non_rom_bits) {
		ret = -ENOMEM;
		goto out_free_new;
	}

	line = buf;
	while (line && *line) {
		unsigned int val;
		uid_t app_id;
		bool is_rom_pkg;
		bool is_system_installer = false;

		p = strchr(line, '\n');
		if (p) {
			*p = '\0';
			tmp = p + 1;
		} else {
			tmp = NULL;
		}

		if (*line == '\0' || *line == '\r') {
			line = tmp;
			continue;
		}

		pkg_name = strsep(&line, " \t\r");
		if (!pkg_name || *pkg_name == '\0') {
			line = tmp;
			continue;
		}
		is_rom_pkg = rom_hide_is_rom_pkg(pkg_name);

		do {
			uid_str = strsep(&line, " \t\r");
		} while (uid_str && *uid_str == '\0');
		if (!uid_str) {
			line = tmp;
			continue;
		}

		if (is_rom_pkg) {
			int col;
			char *tok = NULL;

			for (col = 3; col <= 10; col++) {
				do {
					tok = strsep(&line, " \t\r");
				} while (tok && *tok == '\0');
				if (!tok)
					break;
			}
			if (col > 10 && tok &&
			    (!strcmp(tok, "@system") ||
			     !strcmp(tok, "@product")))
				is_system_installer = true;
		}

		if (!kstrtouint(uid_str, 10, &val)) {
			app_id = val % 100000;
			if (app_id >= ROM_HIDE_UID_MIN &&
			    app_id <= ROM_HIDE_UID_MAX) {
				if (is_rom_pkg && is_system_installer)
					set_bit(app_id - ROM_HIDE_UID_MIN,
						new_bitmap->bits);
				else
					set_bit(app_id - ROM_HIDE_UID_MIN,
						non_rom_bits);
			}
		}

		line = tmp;
	}

	vfree(buf);
	buf = NULL;
	bitmap_andnot(new_bitmap->bits, new_bitmap->bits, non_rom_bits,
		      ROM_HIDE_UID_NUM);
	bitmap_free(non_rom_bits);
	non_rom_bits = NULL;
	count = bitmap_weight(new_bitmap->bits, ROM_HIDE_UID_NUM);

	old_bitmap = rcu_dereference_protected(rom_hide_priority_uid_bitmap,
					       lockdep_is_held(&rom_hide_priority_uid_mutex));
	rcu_assign_pointer(rom_hide_priority_uid_bitmap, new_bitmap);
	new_bitmap = NULL;
	atomic_set(&rom_hide_priority_ready, 1);

out_free_new:
	kfree(new_bitmap);
out_free_buf:
	vfree(buf);
out_close:
	if (fp)
		filp_close(fp, NULL);
out_unlock:
	mutex_unlock(&rom_hide_priority_uid_mutex);
	if (old_bitmap)
		kfree_rcu(old_bitmap, rcu);
	if (!ret)
		ROM_HIDE_LOGI("priority_uid: refreshed %d app UIDs\n", count);
	return ret;
}

static void rom_hide_try_refresh_priority_uids(void)
{
	const struct cred *cred;
	const struct cred *saved;
	int ret;

	if (atomic_read(&rom_hide_priority_ready))
		return;
	if (READ_ONCE(rom_hide_retry_armed)) {
		smp_rmb();
		if (time_before(jiffies, READ_ONCE(rom_hide_next_retry_jiffies)))
			return;
	}

	cred = READ_ONCE(ksu_cred);
	if (!cred)
		return;

	if (atomic_cmpxchg(&rom_hide_priority_refreshing, 0, 1) != 0)
		return;

	saved = override_creds(cred);
	ret = rom_hide_refresh_priority_uids();
	revert_creds(saved);

	if (ret != 0) {
		WRITE_ONCE(rom_hide_next_retry_jiffies, jiffies + 2 * HZ);
		smp_wmb();
		WRITE_ONCE(rom_hide_retry_armed, true);
	}
	atomic_set(&rom_hide_priority_refreshing, 0);
}

/* Lockless lookup; caller must hold rcu_read_lock(). */
bool rom_hide_is_priority_uid(uid_t app_id)
{
	struct rom_hide_uid_bitmap *bitmap;

	if (app_id < ROM_HIDE_UID_MIN || app_id > ROM_HIDE_UID_MAX)
		return false;

	bitmap = rcu_dereference(rom_hide_priority_uid_bitmap);
	if (likely(bitmap))
		return test_bit(app_id - ROM_HIDE_UID_MIN, bitmap->bits);

	return false;
}

/*
 * Lockless self-exemption for ROM apps running in untrusted_app (e.g.
 * Aperture, Etar, Glimpse, Jelly, Twelve, Recorder). Fails open (returns true)
 * while the UID bitmap is not yet published so early boot cannot break them.
 */
bool rom_hide_is_self_rom_app(uid_t app_id)
{
	struct rom_hide_uid_bitmap *bitmap;
	bool ret = true;

	rcu_read_lock();
	bitmap = rcu_dereference(rom_hide_priority_uid_bitmap);
	if (likely(bitmap)) {
		if (app_id >= ROM_HIDE_UID_MIN && app_id <= ROM_HIDE_UID_MAX)
			ret = test_bit(app_id - ROM_HIDE_UID_MIN, bitmap->bits);
		else
			ret = false;
	}
	rcu_read_unlock();
	return ret;
}
#endif /* CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER */

#if defined(CONFIG_KSU_SUSFS_SUS_PATH) || \
	defined(CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER)
void rom_hide_on_boot_completed(void)
{
	if (!READ_ONCE(ksu_boot_completed) ||
	    atomic_read(&rom_hide_shutting_down))
		return;

#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	if (unlikely(atomic_read(&rom_hide_paths_state) != 2)) {
		if (atomic_xchg(&rom_hide_paths_state, 2) != 2)
			rom_hide_mark_all_paths(true);
	} else {
		rom_hide_try_remark_unpinned_paths();
	}
#endif

#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
	if (unlikely(!atomic_read(&rom_hide_priority_ready)))
		rom_hide_try_refresh_priority_uids();
#endif
}

static struct delayed_work rom_hide_work;
static unsigned int rom_hide_work_polls;

static void rom_hide_work_fn(struct work_struct *work)
{
	bool done;

	if (atomic_read(&rom_hide_shutting_down))
		return;

#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	if (atomic_cmpxchg(&rom_hide_paths_state, 0, 1) == 0)
		rom_hide_mark_all_paths(READ_ONCE(ksu_boot_completed));
#endif

	if (READ_ONCE(ksu_boot_completed))
		rom_hide_on_boot_completed();

	done = READ_ONCE(ksu_boot_completed);
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	done = done && (atomic_read(&rom_hide_paths_state) == 2);
#endif
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
	done = done && (atomic_read(&rom_hide_priority_ready) != 0);
#endif
	if (!done && !atomic_read(&rom_hide_shutting_down) &&
	    rom_hide_work_polls < 60) {
		rom_hide_work_polls++;
		schedule_delayed_work(&rom_hide_work, msecs_to_jiffies(2000));
	}
}

static DECLARE_DELAYED_WORK(rom_hide_work, rom_hide_work_fn);

#ifdef CONFIG_KSU_SUSFS_SUS_PATH
static void rom_hide_unpin_array(struct inode **pinned, size_t count)
{
	size_t i;

	for (i = 0; i < count; i++) {
		struct inode *old;

		mutex_lock(&rom_hide_mutex);
		old = pinned[i];
		pinned[i] = NULL;
		mutex_unlock(&rom_hide_mutex);
		if (old)
			iput(old);
	}
}
#endif

static int rom_hide_reboot_notify(struct notifier_block *nb,
				  unsigned long action, void *data)
{
	atomic_set(&rom_hide_shutting_down, 1);
	smp_mb__after_atomic();
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	atomic_set(&rom_hide_paths_state, 2);
#endif
	cancel_delayed_work_sync(&rom_hide_work);
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
	rom_hide_unpin_array(rom_hide_pinned, ARRAY_SIZE(rom_hide_paths));
	rom_hide_unpin_array(rom_hide_untrusted_pinned,
			     ARRAY_SIZE(rom_hide_untrusted_paths));
#endif
	return NOTIFY_DONE;
}

static struct notifier_block rom_hide_reboot_nb = {
	.notifier_call = rom_hide_reboot_notify,
};

static int __init rom_hide_init(void)
{
	BUILD_BUG_ON(BITS_PER_LONG <= AS_FLAGS_ROM_HIDE_UNTRUSTED);
	register_reboot_notifier(&rom_hide_reboot_nb);
	schedule_delayed_work(&rom_hide_work, msecs_to_jiffies(5000));
	return 0;
}
late_initcall(rom_hide_init);
#endif /* CONFIG_KSU_SUSFS_SUS_PATH || CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER */
