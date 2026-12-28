/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_ROM_HIDE_H
#define _LINUX_ROM_HIDE_H

#include <linux/types.h>

#ifdef CONFIG_SECURITY_SELINUX
bool rom_selinux_is_untrusted_app(void);
#else
static __always_inline bool rom_selinux_is_untrusted_app(void)
{
	return false;
}
#endif

#endif /* _LINUX_ROM_HIDE_H */
