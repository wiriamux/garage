// Copyright (C) 2026 Wiriamu <332125173+wiriamux@users.noreply.github.com>
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Power-loss model for the durability tests, loaded with LD_PRELOAD.
//
// It records what a crash of the machine is guaranteed to preserve:
//  - the content of a file as it was at its last fsync/fdatasync;
//  - the entries of a directory as they were at its last fsync.
// Everything else is considered lost. The test rebuilds the trees from
// PL_STORE after killing the process (see powerloss.rs).
//
// PL_STORE  where to record (same filesystem as the roots, outside them)
// PL_ROOTS  colon-separated directories to record
// PL_IGNORE if set, syncs of paths containing this string are not recorded,
//           which models a missing fsync

#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int under_roots(const char *path) {
	const char *roots = getenv("PL_ROOTS");
	while (roots && *roots) {
		const char *end = strchr(roots, ':');
		size_t len = end ? (size_t)(end - roots) : strlen(roots);
		if (!strncmp(path, roots, len) && (path[len] == '/' || path[len] == 0))
			return 1;
		roots = end ? end + 1 : NULL;
	}
	return 0;
}

static void record_file(int fd, const char *store, const struct stat *st) {
	char proc[64], tmp[4096], dst[4096], pin[4096], buf[65536];
	snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
	int in = open(proc, O_RDONLY | O_CLOEXEC);
	if (in < 0)
		return;
	snprintf(tmp, sizeof(tmp), "%s/tmp.%ld", store, syscall(SYS_gettid));
	snprintf(dst, sizeof(dst), "%s/f.%lu", store, (unsigned long)st->st_ino);
	int out = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (out >= 0) {
		ssize_t n;
		while ((n = read(in, buf, sizeof(buf))) > 0)
			if (write(out, buf, n) != n)
				abort();
		close(out);
		rename(tmp, dst);
	}
	close(in);
	// keep the inode allocated so that its number is not reused
	snprintf(pin, sizeof(pin), "%s/pin.%lu", store, (unsigned long)st->st_ino);
	linkat(AT_FDCWD, proc, AT_FDCWD, pin, AT_SYMLINK_FOLLOW);
}

static void record_dir(const char *path, const char *store, const struct stat *st) {
	char tmp[4096], dst[4096];
	DIR *dir = opendir(path);
	if (!dir)
		return;
	snprintf(tmp, sizeof(tmp), "%s/tmp.%ld", store, syscall(SYS_gettid));
	snprintf(dst, sizeof(dst), "%s/d.%lu", store, (unsigned long)st->st_ino);
	FILE *out = fopen(tmp, "we");
	if (out) {
		struct dirent *e;
		while ((e = readdir(dir))) {
			struct stat es;
			if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
				continue;
			if (fstatat(dirfd(dir), e->d_name, &es, AT_SYMLINK_NOFOLLOW))
				continue;
			if (!S_ISDIR(es.st_mode) && !S_ISREG(es.st_mode))
				continue;
			fprintf(out, "%c %lu %s\n", S_ISDIR(es.st_mode) ? 'd' : 'f',
				(unsigned long)es.st_ino, e->d_name);
		}
		fclose(out);
		rename(tmp, dst);
	}
	closedir(dir);
}

static void record(int fd) {
	const char *store = getenv("PL_STORE");
	const char *ignore = getenv("PL_IGNORE");
	char proc[64], path[4096];
	struct stat st;
	if (!store)
		return;
	snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
	ssize_t n = readlink(proc, path, sizeof(path) - 1);
	if (n <= 0)
		return;
	path[n] = 0;
	if (!under_roots(path) || (ignore && *ignore && strstr(path, ignore)))
		return;
	if (fstat(fd, &st))
		return;
	if (S_ISREG(st.st_mode))
		record_file(fd, store, &st);
	else if (S_ISDIR(st.st_mode))
		record_dir(path, store, &st);
}

#define SYNC(name)                                                            \
	int name(int fd) {                                                    \
		static int (*real)(int);                                      \
		if (!real)                                                    \
			real = (int (*)(int))dlsym(RTLD_NEXT, #name);         \
		int ret = real(fd);                                           \
		if (ret == 0)                                                 \
			record(fd);                                           \
		return ret;                                                   \
	}

SYNC(fsync)
SYNC(fdatasync)
