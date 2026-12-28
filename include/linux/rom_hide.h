/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_ROM_HIDE_H
#define _LINUX_ROM_HIDE_H

#include <linux/bits.h>
#include <linux/types.h>

#ifdef CONFIG_SECURITY_SELINUX
bool rom_selinux_is_untrusted_app(void);
#else
static __always_inline bool rom_selinux_is_untrusted_app(void)
{
	return false;
}
#endif

#define AS_FLAGS_ROM_HIDE 48
#define AS_FLAGS_ROM_HIDE_UNTRUSTED 49
#define ROM_HIDE_AS_FLAGS_MASK \
	(BIT(AS_FLAGS_ROM_HIDE) | BIT(AS_FLAGS_ROM_HIDE_UNTRUSTED))

#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
bool rom_hide_is_priority_uid(uid_t app_id);
bool rom_hide_is_self_rom_app(uid_t app_id);
int rom_hide_refresh_priority_uids(void);
#else
static __always_inline bool rom_hide_is_priority_uid(uid_t app_id)
{
	return false;
}

static __always_inline bool rom_hide_is_self_rom_app(uid_t app_id)
{
	return true;
}

static __always_inline int rom_hide_refresh_priority_uids(void)
{
	return 0;
}
#endif

static __always_inline bool rom_hide_match_flags(unsigned long flags, uid_t uid)
{
	if (flags & BIT(AS_FLAGS_ROM_HIDE))
		return true;
	if ((flags & BIT(AS_FLAGS_ROM_HIDE_UNTRUSTED)) &&
	    !rom_hide_is_self_rom_app(uid) &&
	    rom_selinux_is_untrusted_app())
		return true;
	return false;
}

#if defined(CONFIG_KSU_SUSFS) && \
	(defined(CONFIG_KSU_SUSFS_SUS_PATH) || \
	 defined(CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER))
void rom_hide_on_boot_completed(void);
#else
static __always_inline void rom_hide_on_boot_completed(void)
{
}
#endif

#endif /* _LINUX_ROM_HIDE_H */
