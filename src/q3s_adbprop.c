/*
 * q3s_adbprop.c
 *
 * Runtime-only edit of a short Android property value.
 *
 * Android's init property service refuses writes to ro.* properties after
 * boot, but root can still edit the shared-memory property area files under
 * /dev/__properties__. This helper searches every property area for a short
 * prop_info record whose name and current value match, rewrites the value
 * in place with the same length, and verifies the result through libc's
 * property reader.
 *
 * The on-disk prop_info layout on Android 14 is:
 *
 *   offset 0x00  uint32_t serial
 *   offset 0x04  char     value[92]
 *   offset 0x60  char     name[]   (NUL terminated, 4-byte aligned)
 *
 * Because the value length must stay the same, the record layout and serial
 * number do not change. Only the value bytes are written through pwrite() to
 * the tmpfs file, which is visible to every process mapping the property area.
 *
 * Used by the Quest 3S root payload to set ro.secure=0 for the current boot
 * only. A restarted stock adbd then skips drop_privileges(), so its shell
 * children stay uid 0. A reboot restores the original property.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <sys/system_properties.h>

#define PROP_VALUE_SLOT 92    /* sizeof(prop_info.value) */
#define PROP_HEADER_SLOT 96   /* serial(4) + value[92] */
#define PROP_AREA_DATA_OFF 32 /* prop_area header size is at least this much */
#define PROP_AREA_MAX (1024 * 1024) /* sane upper bound for one property area */

/*
 * Search one property area file for a short property record named `name`
 * whose current value is the same length as `newval`, then overwrite only
 * the value bytes. Returns 1 if a matching record was found (already set or
 * newly patched), 0 otherwise.
 */
static int patch_file(const char *path, const char *name, const char *newval)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;

    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size < PROP_AREA_DATA_OFF + PROP_HEADER_SLOT ||
        st.st_size > PROP_AREA_MAX) {
        close(fd);
        return 0;
    }

    /* Read the whole area into memory so validation and the later pwrite
     * work from the same snapshot. */
    unsigned char *buf = malloc((size_t)st.st_size);
    if (!buf) {
        close(fd);
        return 0;
    }
    ssize_t got = pread(fd, buf, (size_t)st.st_size, 0);
    close(fd);
    if (got != st.st_size) {
        free(buf);
        return 0;
    }

    size_t namelen = strlen(name);
    size_t newlen = strlen(newval);
    int patched = 0;

    /*
     * Scan for the NUL-terminated property name. Property names also exist
     * in the trie, so several checks are needed before treating a match as a
     * prop_info record:
     *   - name offset is 4-byte aligned
     *   - the 92 bytes before the name hold a valid short value string
     *   - the value length matches the requested length
     *   - the rest of the value slot is zero padding
     */
    for (size_t off = PROP_AREA_DATA_OFF;
         off + namelen + 1 <= (size_t)got; off++) {
        if (buf[off] != (unsigned char)name[0])
            continue;
        if (memcmp(buf + off, name, namelen) != 0 || buf[off + namelen] != '\0')
            continue;
        /* prop_info records and their name fields are 4-byte aligned. */
        if ((off % 4) != 0 || off < PROP_HEADER_SLOT)
            continue;
        size_t valoff = off - PROP_VALUE_SLOT;
        if (valoff < PROP_AREA_DATA_OFF)
            continue;
        size_t oldlen = strnlen((const char *)(buf + valoff), PROP_VALUE_SLOT);
        if (oldlen >= PROP_VALUE_SLOT || oldlen != newlen)
            continue;
        if (memcmp(buf + valoff, newval, newlen) == 0) {
            /* Already has the requested value. */
            patched = 1;
            continue;
        }
        size_t k;
        for (k = oldlen + 1; k < PROP_VALUE_SLOT; k++) {
            if (buf[valoff + k] != 0)
                break;
        }
        if (k != PROP_VALUE_SLOT)
            continue;

        /* pwrite through the tmpfs file updates the shared mapping seen by
         * libc in this process and in future processes such as adbd. */
        int wfd = open(path, O_RDWR | O_CLOEXEC);
        if (wfd < 0) {
            fprintf(stderr, "open rw %s: %s\n", path, strerror(errno));
            continue;
        }
        ssize_t w = pwrite(wfd, newval, newlen, (off_t)valoff);
        int saved_errno = errno;
        close(wfd);
        if (w != (ssize_t)newlen) {
            fprintf(stderr, "pwrite %s: %s\n", path, strerror(saved_errno));
            continue;
        }
        printf("patched %s: %s=%s (file offset 0x%zx)\n", path, name, newval, valoff);
        patched = 1;
    }

    free(buf);
    return patched;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s NAME VALUE\n", argv[0]);
        return 2;
    }
    const char *name = argv[1];
    const char *want = argv[2];

    /* Read the current value through libc first. This also confirms that the
     * property exists and gives us the length we must preserve. */
    char cur[PROP_VALUE_MAX + 1];
    memset(cur, 0, sizeof(cur));
    if (__system_property_get(name, cur) == 0) {
        fprintf(stderr, "%s: property not found\n", name);
        return 3;
    }
    if (strcmp(cur, want) == 0) {
        printf("%s already %s\n", name, want);
        return 0;
    }
    if (strlen(cur) != strlen(want)) {
        fprintf(stderr, "%s: value length mismatch (current \"%s\", wanted \"%s\")\n",
                name, cur, want);
        return 4;
    }

    /* Every property context has its own area file. Try them all. */
    DIR *dir = opendir("/dev/__properties__");
    if (!dir) {
        fprintf(stderr, "opendir /dev/__properties__: %s\n", strerror(errno));
        return 5;
    }

    int found = 0;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (de->d_name[0] == '.' || strcmp(de->d_name, "properties_serial") == 0)
            continue;
        char path[512];
        int n = snprintf(path, sizeof(path), "/dev/__properties__/%s", de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(path))
            continue;
        if (patch_file(path, name, want))
            found = 1;
    }
    closedir(dir);

    /* Read it back through libc. If the value changed in the area we wrote,
     * this returns 0 and the caller can proceed with the adbd restart. */
    memset(cur, 0, sizeof(cur));
    __system_property_get(name, cur);
    printf("readback %s=%s\n", name, cur);
    return (found && strcmp(cur, want) == 0) ? 0 : 1;
}
