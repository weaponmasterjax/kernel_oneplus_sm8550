/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _SELINUX_ROM_SELINUX_HIDE_H_
#define _SELINUX_ROM_SELINUX_HIDE_H_

#include <linux/cred.h>
#include <linux/string.h>
#include <linux/types.h>

static __always_inline bool is_rom_app_uid(void)
{
	return (current_uid().val % 100000) >= 10000;
}

static __always_inline bool rom_strn_icontains(const char *haystack, size_t hlen,
				      const char *needle, size_t nlen)
{
	size_t i, j;

	if (!haystack || !needle || nlen == 0 || hlen < nlen)
		return false;

	for (i = 0; i <= hlen - nlen; i++) {
		unsigned char c0 = (unsigned char)haystack[i];
		unsigned char n0 = (unsigned char)needle[0];

		if (c0 >= 'A' && c0 <= 'Z')
			c0 += 'a' - 'A';
		if (c0 != n0)
			continue;

		for (j = 1; j < nlen; j++) {
			unsigned char cj = (unsigned char)haystack[i + j];
			unsigned char nj = (unsigned char)needle[j];

			if (cj >= 'A' && cj <= 'Z')
				cj += 'a' - 'A';
			if (cj != nj)
				break;
		}
		if (j == nlen)
			return true;
	}
	return false;
}

#define ROM_HAS_TOKEN(buf, len, lit) \
	rom_strn_icontains((buf), (len), (lit), sizeof(lit) - 1)

/*
 * Check a bounded, potentially non-NUL-terminated SELinux context buffer
 * for custom ROM (LineageOS / Bliss) type markers.
 * Note: all literals MUST be lowercase. Standalone context queries for stock
 * AOSP types (e.g. fsck_untrusted) remain valid; only fsck_untrusted self
 * access-pair probes are rejected below.
 */
static __always_inline bool is_rom_hidden_selinux_context(const char *buf, size_t len)
{
	if (!buf || len == 0)
		return false;

	while (len > 0 && (*buf == ' ' || *buf == '\t' ||
			   *buf == '\n' || *buf == '\r')) {
		buf++;
		len--;
	}
	if (len == 0)
		return false;
	if (len > 4096)
		len = 4096;

	if (ROM_HAS_TOKEN(buf, len, "lineage") ||
	    ROM_HAS_TOKEN(buf, len, "livedisplay") ||
	    ROM_HAS_TOKEN(buf, len, "adbroot") ||
	    ROM_HAS_TOKEN(buf, len, "custom_version_prop") ||
	    ROM_HAS_TOKEN(buf, len, "bliss"))
		return true;

	return false;
}

/*
 * Check parsed /sys/fs/selinux/access contexts (already whitespace-stripped
 * by sscanf in sel_write_access / susfs_sel_write_access).
 */
static __always_inline bool is_rom_hidden_selinux_access_pair(const char *scon,
						     const char *tcon)
{
	size_t slen = scon ? strlen(scon) : 0;
	size_t tlen = tcon ? strlen(tcon) : 0;

	if (is_rom_hidden_selinux_context(scon, slen) ||
	    is_rom_hidden_selinux_context(tcon, tlen))
		return true;

	if ((ROM_HAS_TOKEN(scon, slen, "u:r:shell:s0") &&
	     ROM_HAS_TOKEN(tcon, tlen, "u:r:su:s0")) ||
	    (ROM_HAS_TOKEN(scon, slen, "u:r:su:s0") &&
	     ROM_HAS_TOKEN(tcon, tlen, "u:r:shell:s0")))
		return true;

	if (ROM_HAS_TOKEN(scon, slen, "u:r:fsck_untrusted:s0") &&
	    ROM_HAS_TOKEN(tcon, tlen, "u:r:fsck_untrusted:s0"))
		return true;

	return false;
}

#undef ROM_HAS_TOKEN

#endif /* _SELINUX_ROM_SELINUX_HIDE_H_ */
