// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
//
// The fs/dax shared-read series' own test program (v6; sha256
// de871b7e6b8c0481c50f40296baa874af600caf51693583bfe3fc11c1212120e, with
// --keep and --check-kept), tested against dc802643f13e..c93c18bb0788 on
// v7.4-rc5 in /Volumes/srcdir/dax-test, kept as it is there so the two stay
// one: test_dax_disk_cow.rs builds it into the guest's root filesystem and
// runs it on XFS dax=always over /dev/vext0. Its fault-injection cases
// (failslab, fail_page_alloc) run on the debug guest kernel and print SKIP on
// the others.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAGE_SZ 4096UL
#define PMD_SZ  (2UL * 1024 * 1024)
#define PMD_PAGES (PMD_SZ / PAGE_SZ)

static __thread sigjmp_buf g_jmp;
static __thread volatile sig_atomic_t g_jmp_armed = 0;
static atomic_int g_any_sigbus = 0;

static void sigbus_handler(int sig)
{
	(void)sig;
	atomic_fetch_add(&g_any_sigbus, 1);
	if (g_jmp_armed) {
		g_jmp_armed = 0;
		siglongjmp(g_jmp, 1);
	}
	_exit(128 + SIGBUS);
}

static uint8_t expected_byte(unsigned int page_idx, uint8_t salt)
{
	return (uint8_t)(((page_idx * 37U) ^ salt ^ 0x5aU) & 0xffU);
}

static void *mmap_pmd_aligned(int fd, size_t len, int prot)
{
	size_t reserve = len + PMD_SZ;
	void *raw = mmap(NULL, reserve, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (raw == MAP_FAILED) {
		perror("mmap reserve");
		exit(1);
	}
	uintptr_t aligned = ((uintptr_t)raw + PMD_SZ - 1) & ~(PMD_SZ - 1);
	void *p = mmap((void *)aligned, len, prot, MAP_SHARED | MAP_FIXED, fd, 0);
	if (p == MAP_FAILED) {
		perror("mmap fixed");
		exit(1);
	}
	if (aligned > (uintptr_t)raw)
		munmap(raw, aligned - (uintptr_t)raw);
	uintptr_t tail = aligned + len;
	uintptr_t raw_end = (uintptr_t)raw + reserve;
	if (raw_end > tail)
		munmap((void *)tail, raw_end - tail);
	return p;
}

static long get_vma_rss_kb(void *addr)
{
	FILE *f = fopen("/proc/self/smaps", "r");
	if (!f)
		return -1;
	char line[512];
	uintptr_t target = (uintptr_t)addr;
	int in_vma = 0;
	long kb = 0;
	while (fgets(line, sizeof(line), f)) {
		unsigned long start, end;
		if (sscanf(line, "%lx-%lx ", &start, &end) == 2) {
			in_vma = (target >= start && target < end);
		} else if (in_vma && strncmp(line, "Rss:", 4) == 0) {
			sscanf(line + 4, "%ld", &kb);
			break;
		}
	}
	fclose(f);
	return kb;
}

static int create_file(const char *path, size_t len, uint8_t salt)
{
	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		perror(path);
		exit(1);
	}
	if (fallocate(fd, 0, 0, (off_t)len) < 0 && errno != EOPNOTSUPP) {
		perror("fallocate");
		exit(1);
	}
	uint8_t *buf = malloc(len);
	if (!buf) {
		perror("malloc");
		exit(1);
	}
	for (unsigned int p = 0; p < len / PAGE_SZ; p++)
		memset(buf + (size_t)p * PAGE_SZ, expected_byte(p, salt), PAGE_SZ);
	size_t done = 0;
	while (done < len) {
		ssize_t n = write(fd, buf + done, len - done);
		if (n <= 0) {
			perror("write");
			exit(1);
		}
		done += (size_t)n;
	}
	free(buf);
	if (fsync(fd) < 0) {
		perror("fsync");
		exit(1);
	}
	return fd;
}

static int clone_file(const char *path, int src_fd)
{
	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		perror(path);
		exit(1);
	}
	if (ioctl(fd, FICLONE, src_fd) < 0) {
		perror("FICLONE");
		exit(1);
	}
	if (fsync(fd) < 0) {
		perror("fsync clone");
		exit(1);
	}
	return fd;
}

/*
 * Expected content of a test file: page p filled with expected_byte(p, salt)
 * as create_file() wrote it, then each write applied in order, so a later
 * write wins where two overlap.  Every case describes the files it wrote this
 * way and checks every byte of them before removing them.  Under --keep the
 * last round's files stay on disk and the description is printed as a KEEP
 * line, which --check-kept parses to check the same files again later, e.g.
 * after a reboot.
 */
#define EXPECT_MAX_WRITES 8

struct expect_write {
	size_t off;
	size_t len;
	uint8_t val;
};

struct file_expect {
	char name[64];
	char path[256];
	size_t size;
	uint8_t salt;
	unsigned int nr_writes;
	struct expect_write writes[EXPECT_MAX_WRITES];
};

static void expect_init(struct file_expect *e, const char *name,
			const char *path, size_t size, uint8_t salt)
{
	memset(e, 0, sizeof(*e));
	snprintf(e->name, sizeof(e->name), "%s", name);
	snprintf(e->path, sizeof(e->path), "%s", path);
	e->size = size;
	e->salt = salt;
}

static int expect_add_write(struct file_expect *e, size_t off, size_t len,
			    uint8_t val)
{
	if (e->nr_writes == EXPECT_MAX_WRITES || len == 0 ||
	    off > e->size || len > e->size - off)
		return -1;
	e->writes[e->nr_writes++] = (struct expect_write){ off, len, val };
	return 0;
}

static void expect_write(struct file_expect *e, size_t off, size_t len,
			 uint8_t val)
{
	if (expect_add_write(e, off, len, val) < 0) {
		fprintf(stderr, "expect_write: bad write %zu+%zu to %s\n",
			off, len, e->path);
		exit(1);
	}
}

/* Compare every byte of e->path with @e and report the first difference. */
static int expect_check(const struct file_expect *e)
{
	int fd = open(e->path, O_RDONLY);
	if (fd < 0) {
		printf("FAIL [%s]: open %s: %s\n", e->name, e->path,
		       strerror(errno));
		return 1;
	}
	struct stat st = { 0 };
	if (fstat(fd, &st) < 0 || (size_t)st.st_size != e->size) {
		printf("FAIL [%s]: %s has size %lld, expected %zu\n", e->name,
		       e->path, (long long)st.st_size, e->size);
		close(fd);
		return 1;
	}

	uint8_t *exp = malloc(e->size);
	uint8_t *got = malloc(e->size);
	if (!exp || !got) {
		perror("malloc");
		exit(1);
	}
	for (size_t p = 0; p < e->size / PAGE_SZ; p++)
		memset(exp + p * PAGE_SZ, expected_byte((unsigned int)p, e->salt),
		       PAGE_SZ);
	for (unsigned int i = 0; i < e->nr_writes; i++)
		memset(exp + e->writes[i].off, e->writes[i].val,
		       e->writes[i].len);

	int failed = 0;
	size_t done = 0;
	while (done < e->size) {
		ssize_t n = pread(fd, got + done, e->size - done, (off_t)done);
		if (n <= 0) {
			printf("FAIL [%s]: pread %s at %zu: %s\n", e->name,
			       e->path, done, n < 0 ? strerror(errno) : "EOF");
			failed = 1;
			break;
		}
		done += (size_t)n;
	}
	if (!failed && memcmp(exp, got, e->size) != 0) {
		size_t first = 0, bad = 0;
		for (size_t i = e->size; i-- > 0;) {
			if (exp[i] != got[i]) {
				first = i;
				bad++;
			}
		}
		printf("FAIL [%s]: %s differs in %zu bytes, first at %zu (page %zu): got 0x%02x exp 0x%02x\n",
		       e->name, e->path, bad, first, first / PAGE_SZ,
		       got[first], exp[first]);
		failed = 1;
	}
	free(exp);
	free(got);
	close(fd);
	return failed;
}

static void expect_print(const struct file_expect *e)
{
	printf("KEEP case=%s size=%zu salt=0x%02x writes=", e->name, e->size,
	       e->salt);
	if (!e->nr_writes)
		printf("-");
	for (unsigned int i = 0; i < e->nr_writes; i++)
		printf("%s%zu+%zu=0x%02x", i ? "," : "", e->writes[i].off,
		       e->writes[i].len, e->writes[i].val);
	printf(" path=%s\n", e->path);
}

/* Parse a line printed by expect_print(); anything before "KEEP case=" is skipped. */
static int expect_parse(const char *line, struct file_expect *e)
{
	const char *s = strstr(line, "KEEP case=");
	char writes[512];
	unsigned int salt;
	int pos = 0;

	memset(e, 0, sizeof(*e));
	if (!s || sscanf(s, "KEEP case=%63s size=%zu salt=0x%x writes=%511s path=%n",
			 e->name, &e->size, &salt, writes, &pos) != 4 || !pos)
		return -1;
	if (salt > 0xff || e->size == 0 || e->size % PAGE_SZ)
		return -1;
	e->salt = (uint8_t)salt;

	size_t len = strcspn(s + pos, "\r\n");
	if (len == 0 || len >= sizeof(e->path))
		return -1;
	memcpy(e->path, s + pos, len);

	if (strcmp(writes, "-") == 0)
		return 0;
	char *save = NULL;
	for (char *w = strtok_r(writes, ",", &save); w;
	     w = strtok_r(NULL, ",", &save)) {
		size_t off, wlen;
		unsigned int val;
		int end = 0;
		if (sscanf(w, "%zu+%zu=0x%x%n", &off, &wlen, &val, &end) != 3 ||
		    w[end] != '\0' || val > 0xff ||
		    expect_add_write(e, off, wlen, (uint8_t)val) < 0)
			return -1;
	}
	return 0;
}

/* --keep: leave each case's last-round files and print KEEP lines for them. */
static int g_keep = 0;
static struct file_expect g_kept[8];
static int g_nr_kept = 0;

/*
 * Finish a round's files: unless the round already failed, check every byte
 * of each.  Then remove them, or under --keep on a passing last round leave
 * them for case_result() to report.  Returns the round's updated failed flag.
 */
static int settle_files(int failed, int last_round,
			const struct file_expect *ex, int n)
{
	for (int i = 0; i < n && !failed; i++)
		failed = expect_check(&ex[i]);

	if (g_keep && last_round && !failed) {
		for (int i = 0; i < n; i++) {
			if (g_nr_kept == (int)(sizeof(g_kept) / sizeof(g_kept[0]))) {
				fprintf(stderr, "settle_files: too many kept files\n");
				exit(1);
			}
			g_kept[g_nr_kept++] = ex[i];
		}
		return 0;
	}
	for (int i = 0; i < n; i++)
		unlink(ex[i].path);
	return failed;
}

/* Print a case's PASS line followed by the KEEP lines of the files it left. */
static int case_result(const char *name, int failed)
{
	if (!failed) {
		printf("PASS [%s]\n", name);
		for (int i = 0; i < g_nr_kept; i++)
			expect_print(&g_kept[i]);
	}
	g_nr_kept = 0;
	return failed;
}

/*
 * --check-kept: read KEEP lines (other lines are ignored, so a whole earlier
 * log can be fed in) from stdin and check each file.  With @dir, each file is
 * looked up by its basename in @dir instead of by the path printed.
 */
static int run_check_kept(const char *dir)
{
	char line[2048];
	int ok = 0, bad = 0;

	while (fgets(line, sizeof(line), stdin)) {
		if (!strstr(line, "KEEP case="))
			continue;
		struct file_expect e;
		if (expect_parse(line, &e) < 0) {
			printf("FAIL: malformed KEEP line: %s", line);
			bad++;
			continue;
		}
		if (dir) {
			const char *base = strrchr(e.path, '/');
			char path[2 * sizeof(e.path)];
			int n = snprintf(path, sizeof(path), "%s/%s", dir,
					 base ? base + 1 : e.path);
			if (n < 0 || (size_t)n >= sizeof(e.path)) {
				printf("FAIL [%s]: %s is too long under %s\n",
				       e.name, e.path, dir);
				bad++;
				continue;
			}
			memcpy(e.path, path, (size_t)n + 1);
		}
		if (expect_check(&e)) {
			bad++;
		} else {
			printf("OK [%s] %s\n", e.name, e.path);
			ok++;
		}
	}
	printf("=== KEPT: %d ok, %d failed ===\n", ok, bad);
	return (bad || !ok) ? 1 : 0;
}

static int run_cow_in_pmd_test(const char *name, const char *dir,
			       unsigned int cow_page_idx, int map_twin_pmd)
{
	char p1[256], p2[256];
	snprintf(p1, sizeof(p1), "%s/%s_a", dir, name);
	snprintf(p2, sizeof(p2), "%s/%s_b", dir, name);

	uint8_t salt = (uint8_t)(cow_page_idx + 17);
	int fd1 = create_file(p1, PMD_SZ, salt);
	int fd2 = clone_file(p2, fd1);

	/* Map f1 with 2 MiB alignment and read to establish a shared PMD entry */
	volatile uint8_t *v1 = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ | PROT_WRITE);
	volatile uint8_t b0 = v1[0];
	if (b0 != expected_byte(0, salt)) {
		printf("FAIL [%s]: initial read mismatch 0x%02x != 0x%02x\n",
		       name, b0, expected_byte(0, salt));
		return 1;
	}
	long pmd_kb = get_vma_rss_kb((void *)v1);
	printf("[%s] initial v1 Rss=%ld kB\n", name, pmd_kb);
	if (pmd_kb < 2048) {
		printf("FAIL [%s]: expected PMD mapping (2048 kB), got %ld kB\n", name, pmd_kb);
		return 1;
	}

	volatile uint8_t *v_twin = NULL;
	if (map_twin_pmd) {
		v_twin = mmap_pmd_aligned(fd2, PMD_SZ, PROT_READ);
		volatile uint8_t bt = v_twin[0];
		(void)bt;
		long twin_kb = get_vma_rss_kb((void *)v_twin);
		printf("[%s] twin v2 Rss=%ld kB\n", name, twin_kb);
	}

	/* Force a 4K CoW write fault at cow_page_idx using a 4K VMA */
	off_t cow_off = (off_t)cow_page_idx * PAGE_SZ;
	volatile uint8_t *v_cow = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
				       MAP_SHARED, fd1, cow_off);
	if (v_cow == MAP_FAILED) {
		perror("mmap 4k cow");
		return 1;
	}
	uint8_t new_val = (uint8_t)(expected_byte(cow_page_idx, salt) ^ 0xffU);
	g_jmp_armed = 1;
	if (sigsetjmp(g_jmp, 1) != 0) {
		printf("FAIL [%s]: SIGBUS during 4K CoW write at page %u\n",
		       name, cow_page_idx);
		return 1;
	}
	v_cow[0] = new_val;
	g_jmp_armed = 0;
	munmap((void *)v_cow, PAGE_SZ);

	/* Now read EVERY 4K page in [0 .. PMD_SZ) via v1 */
	volatile int failed = 0;
	for (volatile unsigned int p = 0; p < PMD_PAGES; p++) {
		g_jmp_armed = 1;
		if (sigsetjmp(g_jmp, 1) != 0) {
			printf("FAIL [%s]: SIGBUS on read at page %u (after 4K CoW at page %u)\n",
			       name, (unsigned int)p, cow_page_idx);
			failed = 1;
			break;
		}
		uint8_t got = v1[p * PAGE_SZ];
		g_jmp_armed = 0;
		uint8_t exp = (p == cow_page_idx) ? new_val : expected_byte(p, salt);
		if (got != exp) {
			printf("FAIL [%s]: data mismatch at page %u: got 0x%02x exp 0x%02x\n",
			       name, (unsigned int)p, got, exp);
			failed = 1;
			break;
		}
	}

	/* Verify twin f2 is untouched */
	if (!failed) {
		volatile uint8_t *check2 = v_twin ? v_twin :
			mmap_pmd_aligned(fd2, PMD_SZ, PROT_READ);
		for (volatile unsigned int p = 0; p < PMD_PAGES; p++) {
			g_jmp_armed = 1;
			if (sigsetjmp(g_jmp, 1) != 0) {
				printf("FAIL [%s]: SIGBUS reading twin f2 page %u\n", name, (unsigned int)p);
				failed = 1;
				break;
			}
			uint8_t got = check2[p * PAGE_SZ];
			g_jmp_armed = 0;
			uint8_t exp = expected_byte(p, salt);
			if (got != exp) {
				printf("FAIL [%s]: twin f2 corrupted at page %u: got 0x%02x exp 0x%02x\n",
				       name, (unsigned int)p, got, exp);
				failed = 1;
				break;
			}
		}
		if (!v_twin)
			munmap((void *)check2, PMD_SZ);
	}

	if (v_twin)
		munmap((void *)v_twin, PMD_SZ);
	fsync(fd1);
	munmap((void *)v1, PMD_SZ);
	close(fd1);
	close(fd2);

	struct file_expect ex[2];
	expect_init(&ex[0], name, p1, PMD_SZ, salt);
	expect_write(&ex[0], cow_off, 1, new_val);
	expect_init(&ex[1], name, p2, PMD_SZ, salt);
	failed = settle_files(failed, 1, ex, 2);
	return case_result(name, failed);
}

static int run_cow_pmd_multi_writes_test(const char *dir)
{
	char p1[256], p2[256];
	snprintf(p1, sizeof(p1), "%s/multi_a", dir);
	snprintf(p2, sizeof(p2), "%s/multi_b", dir);

	const uint8_t salt = 0x91;
	int fd1 = create_file(p1, PMD_SZ, salt);
	int fd2 = clone_file(p2, fd1);

	volatile uint8_t *v1 = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ | PROT_WRITE);
	volatile uint8_t b0 = v1[0];
	(void)b0;
	long pmd_kb = get_vma_rss_kb((void *)v1);
	if (pmd_kb < 2048) {
		printf("FAIL [cow_pmd_multi_writes]: expected PMD (2048 kB), got %ld kB\n", pmd_kb);
		return 1;
	}

	const unsigned int targets[] = { 0, 1, 127, 256, 511 };
	uint8_t mutated[PMD_PAGES];
	memset(mutated, 0, sizeof(mutated));

	for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
		unsigned int pg = targets[i];
		volatile uint8_t *vc = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
					    MAP_SHARED, fd1, (off_t)pg * PAGE_SZ);
		if (vc == MAP_FAILED) {
			perror("mmap multi");
			return 1;
		}
		g_jmp_armed = 1;
		if (sigsetjmp(g_jmp, 1) != 0) {
			printf("FAIL [cow_pmd_multi_writes]: SIGBUS writing page %u\n", pg);
			return 1;
		}
		vc[0] = (uint8_t)(expected_byte(pg, salt) ^ 0xffU);
		g_jmp_armed = 0;
		mutated[pg] = 1;
		munmap((void *)vc, PAGE_SZ);
	}

	fsync(fd1);

	volatile int failed = 0;
	for (volatile unsigned int p = 0; p < PMD_PAGES; p++) {
		g_jmp_armed = 1;
		if (sigsetjmp(g_jmp, 1) != 0) {
			printf("FAIL [cow_pmd_multi_writes]: SIGBUS reading page %u\n", (unsigned int)p);
			failed = 1;
			break;
		}
		uint8_t got = v1[p * PAGE_SZ];
		g_jmp_armed = 0;
		uint8_t exp = expected_byte(p, salt);
		if (mutated[p])
			exp ^= 0xffU;
		if (got != exp) {
			printf("FAIL [cow_pmd_multi_writes]: page %u got 0x%02x exp 0x%02x\n",
			       (unsigned int)p, got, exp);
			failed = 1;
			break;
		}
	}

	if (!failed) {
		volatile uint8_t *v2 = mmap_pmd_aligned(fd2, PMD_SZ, PROT_READ);
		for (unsigned int p = 0; p < PMD_PAGES; p++) {
			if (v2[p * PAGE_SZ] != expected_byte(p, salt)) {
				printf("FAIL [cow_pmd_multi_writes]: twin corrupted at page %u\n", p);
				failed = 1;
				break;
			}
		}
		munmap((void *)v2, PMD_SZ);
	}

	munmap((void *)v1, PMD_SZ);
	close(fd1);
	close(fd2);

	struct file_expect ex[2];
	expect_init(&ex[0], "cow_pmd_multi_writes", p1, PMD_SZ, salt);
	for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++)
		expect_write(&ex[0], (size_t)targets[i] * PAGE_SZ, 1,
			     (uint8_t)(expected_byte(targets[i], salt) ^ 0xffU));
	expect_init(&ex[1], "cow_pmd_multi_writes", p2, PMD_SZ, salt);
	failed = settle_files(failed, 1, ex, 2);
	return case_result("cow_pmd_multi_writes", failed);
}

struct reader_ctx {
	volatile uint8_t *vma;
	uint8_t salt;
	atomic_int *stop;
	atomic_int *errors;
	atomic_long *reads;
};

static void *concurrent_reader(void *arg)
{
	struct reader_ctx *ctx = arg;
	unsigned int step = 0;
	while (!atomic_load(ctx->stop)) {
		unsigned int p = (step * 13U) % PMD_PAGES;
		step++;
		g_jmp_armed = 1;
		if (sigsetjmp(g_jmp, 1) != 0) {
			atomic_fetch_add(ctx->errors, 1);
			return NULL;
		}
		uint8_t got = ctx->vma[p * PAGE_SZ];
		g_jmp_armed = 0;
		uint8_t old_v = expected_byte(p, ctx->salt);
		uint8_t new_v = (uint8_t)(old_v ^ 0xffU);
		if (got != old_v && got != new_v) {
			atomic_fetch_add(ctx->errors, 1);
			return NULL;
		}
		atomic_fetch_add(ctx->reads, 1);
	}
	return NULL;
}

static int run_cow_pmd_concurrent_test(const char *dir)
{
	const int rounds = 16;
	const unsigned int offsets[] = { 0, 63, 128, 255, 511 };
	volatile int failed = 0;
	volatile long total_reads = 0;

	for (volatile int r = 0; r < rounds && !failed; r++) {
		char p1[256], p2[256];
		snprintf(p1, sizeof(p1), "%s/conc_%d_a", dir, r);
		snprintf(p2, sizeof(p2), "%s/conc_%d_b", dir, r);

		uint8_t salt = (uint8_t)(0x40 + r);
		int fd1 = create_file(p1, PMD_SZ, salt);
		int fd2 = clone_file(p2, fd1);

		volatile uint8_t *v1 = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ | PROT_WRITE);
		volatile uint8_t b0 = v1[0];
		(void)b0;

		atomic_int stop = 0, errors = 0;
		atomic_long reads = 0;
		struct reader_ctx ctx = {
			.vma = v1,
			.salt = salt,
			.stop = &stop,
			.errors = &errors,
			.reads = &reads,
		};

		pthread_t th[4];
		for (int t = 0; t < 4; t++) {
			if (pthread_create(&th[t], NULL, concurrent_reader, &ctx) != 0) {
				perror("pthread_create");
				exit(1);
			}
		}

		/* Give readers a head start to contend on PMD entry / waitqueue */
		while (atomic_load(&reads) < 64 && !atomic_load(&errors))
			sched_yield();

		unsigned int pg = offsets[r % (sizeof(offsets) / sizeof(offsets[0]))];
		volatile uint8_t *vc = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
					    MAP_SHARED, fd1, (off_t)pg * PAGE_SZ);
		if (vc == MAP_FAILED) {
			perror("mmap conc");
			exit(1);
		}
		g_jmp_armed = 1;
		if (sigsetjmp(g_jmp, 1) != 0) {
			printf("FAIL [cow_pmd_concurrent]: writer SIGBUS round %d page %u\n", r, pg);
			failed = 1;
		} else {
			vc[0] = (uint8_t)(expected_byte(pg, salt) ^ 0xffU);
			g_jmp_armed = 0;
		}
		munmap((void *)vc, PAGE_SZ);

		long target_reads = atomic_load(&reads) + 2000;
		while (atomic_load(&reads) < target_reads && !atomic_load(&errors))
			sched_yield();

		atomic_store(&stop, 1);
		for (int t = 0; t < 4; t++)
			pthread_join(th[t], NULL);

		total_reads += atomic_load(&reads);
		if (atomic_load(&errors) > 0) {
			printf("FAIL [cow_pmd_concurrent]: %d reader errors on round %d (page %u)\n",
			       atomic_load(&errors), r, pg);
			failed = 1;
		}

		fsync(fd1);
		munmap((void *)v1, PMD_SZ);
		close(fd1);
		close(fd2);

		struct file_expect ex[2];
		expect_init(&ex[0], "cow_pmd_concurrent", p1, PMD_SZ, salt);
		expect_write(&ex[0], (size_t)pg * PAGE_SZ, 1,
			     (uint8_t)(expected_byte(pg, salt) ^ 0xffU));
		expect_init(&ex[1], "cow_pmd_concurrent", p2, PMD_SZ, salt);
		failed = settle_files(failed, r == rounds - 1, ex, 2);
	}

	printf("[cow_pmd_concurrent] rounds=%d total_reads=%ld\n", rounds, total_reads);
	return case_result("cow_pmd_concurrent", failed);
}

static int run_shared_read_pingpong_test(const char *dir)
{
	char p1[256], p2[256];
	snprintf(p1, sizeof(p1), "%s/pingpong_a", dir);
	snprintf(p2, sizeof(p2), "%s/pingpong_b", dir);

	int fd1 = create_file(p1, PMD_SZ, 0x33);
	int fd2 = clone_file(p2, fd1);

	/* VMA 1: 2 MiB PMD read */
	volatile uint8_t *v1 = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ);
	volatile uint8_t x = v1[0];
	(void)x;
	long before_kb = get_vma_rss_kb((void *)v1);

	/* VMA 2: 4K PTE read on same shared file */
	volatile uint8_t *v2 = mmap(NULL, PAGE_SZ, PROT_READ, MAP_SHARED, fd1, PAGE_SZ);
	if (v2 == MAP_FAILED) {
		perror("mmap v2");
		return 1;
	}
	x = v2[0];
	(void)x;
	long after_kb = get_vma_rss_kb((void *)v1);

	/* Warm both VMAs, then alternate reads 200 times and count minor faults */
	x = v1[PAGE_SZ];
	x = v2[0];
	struct rusage ru1, ru2;
	getrusage(RUSAGE_SELF, &ru1);
	for (int i = 0; i < 200; i++) {
		x = v1[PAGE_SZ];
		x = v2[0];
	}
	getrusage(RUSAGE_SELF, &ru2);
	long faults = ru2.ru_minflt - ru1.ru_minflt;

	printf("[pingpong] Rss before=%ld kB after=%ld kB extra_minflt=%ld\n",
	       before_kb, after_kb, faults);

	munmap((void *)v2, PAGE_SZ);
	munmap((void *)v1, PMD_SZ);
	close(fd1);
	close(fd2);

	int failed = 0;
	if (before_kb < 2048 || after_kb < 2048 || faults > 2) {
		printf("FAIL [pingpong]: PMD dropped or read ping-pong detected\n");
		failed = 1;
	}
	struct file_expect ex[2];
	expect_init(&ex[0], "pingpong", p1, PMD_SZ, 0x33);
	expect_init(&ex[1], "pingpong", p2, PMD_SZ, 0x33);
	failed = settle_files(failed, 1, ex, 2);
	return case_result("pingpong", failed);
}

static int run_non_cow_write_in_pmd_test(const char *dir)
{
	char p1[256];
	snprintf(p1, sizeof(p1), "%s/noncow_a", dir);
	int fd = create_file(p1, PMD_SZ, 0x77);

	volatile uint8_t *v1 = mmap_pmd_aligned(fd, PMD_SZ, PROT_READ | PROT_WRITE);
	volatile uint8_t x = v1[0];
	(void)x;
	long before_kb = get_vma_rss_kb((void *)v1);

	volatile uint8_t *v2 = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
				    MAP_SHARED, fd, PAGE_SZ);
	if (v2 == MAP_FAILED) {
		perror("mmap noncow v2");
		return 1;
	}
	v2[0] = 0xee;
	long after_kb = get_vma_rss_kb((void *)v1);
	fsync(fd);

	int ok = (before_kb >= 2048 && after_kb >= 2048 && v1[PAGE_SZ] == 0xee);
	printf("[noncow_write] Rss before=%ld kB after=%ld kB val=0x%02x\n",
	       before_kb, after_kb, v1[PAGE_SZ]);

	munmap((void *)v2, PAGE_SZ);
	munmap((void *)v1, PMD_SZ);
	close(fd);

	int failed = 0;
	if (!ok) {
		printf("FAIL [noncow_write]\n");
		failed = 1;
	}
	struct file_expect ex;
	expect_init(&ex, "noncow_write", p1, PMD_SZ, 0x77);
	expect_write(&ex, PAGE_SZ, 1, 0xee);
	failed = settle_files(failed, 1, &ex, 1);
	return case_result("noncow_write", failed);
}

static int write_sysfs_str(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY);
	if (fd < 0)
		return -1;
	ssize_t n = write(fd, val, strlen(val));
	close(fd);
	return (n == (ssize_t)strlen(val)) ? 0 : -1;
}

static long read_sysfs_long(const char *path)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	char buf[64];
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = '\0';
	return strtol(buf, NULL, 10);
}

struct writer_ctx {
	volatile uint8_t *vma;
	size_t byte_off;
	uint8_t val;
	int enable_fail;
	pthread_barrier_t *bar;
	atomic_int *errors;
};

static void *concurrent_cow_writer(void *arg)
{
	struct writer_ctx *ctx = arg;
	char fail_path[128];
	long tid = syscall(SYS_gettid);
	snprintf(fail_path, sizeof(fail_path), "/proc/self/task/%ld/make-it-fail", tid);

	if (ctx->enable_fail)
		write_sysfs_str(fail_path, "1");
	pthread_barrier_wait(ctx->bar);
	if (!ctx->enable_fail) {
		for (volatile int spin = 0; spin < 500; spin++)
			;
	}

	g_jmp_armed = 1;
	if (sigsetjmp(g_jmp, 1) != 0) {
		atomic_fetch_add(ctx->errors, 1);
	} else {
		ctx->vma[ctx->byte_off] = ctx->val;
		g_jmp_armed = 0;
	}

	if (ctx->enable_fail)
		write_sysfs_str(fail_path, "0");
	return NULL;
}

static int run_cow_pmd_failslab_writers_test(const char *dir)
{
	int have_failslab = (access("/sys/kernel/debug/failslab/probability", W_OK) == 0 &&
			     access("/sys/kernel/slab/radix_tree_node/failslab", W_OK) == 0);
	const long start_times = 100000;

	if (have_failslab) {
		if (write_sysfs_str("/sys/kernel/slab/radix_tree_node/failslab", "1") < 0 ||
		    write_sysfs_str("/sys/kernel/debug/failslab/cache-filter", "1") < 0 ||
		    write_sysfs_str("/sys/kernel/debug/failslab/ignore-gfp-wait", "1") < 0 ||
		    write_sysfs_str("/sys/kernel/debug/failslab/task-filter", "1") < 0 ||
		    write_sysfs_str("/sys/kernel/debug/failslab/verbose", "0") < 0 ||
		    write_sysfs_str("/sys/kernel/debug/failslab/times", "100000") < 0 ||
		    write_sysfs_str("/sys/kernel/debug/failslab/probability", "100") < 0) {
			printf("FAIL [cow_pmd_failslab_writers]: failed to configure failslab\n");
			return 1;
		}
	}

	const int rounds = 32;
	const unsigned int offsets[] = { 1, 63, 127, 256, 511 };
	int failed = 0;

	for (int r = 0; r < rounds && !failed; r++) {
		char p1[256], p2[256];
		snprintf(p1, sizeof(p1), "%s/fslab_%d_a", dir, r);
		snprintf(p2, sizeof(p2), "%s/fslab_%d_b", dir, r);

		uint8_t salt = (uint8_t)(0x80 + r);
		int fd1 = create_file(p1, PMD_SZ, salt);
		int fd2 = clone_file(p2, fd1);

		volatile uint8_t *v1 = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ | PROT_WRITE);
		volatile uint8_t b0 = v1[0];
		(void)b0;

		unsigned int pg = offsets[r % (sizeof(offsets) / sizeof(offsets[0]))];
		uint8_t orig = expected_byte(pg, salt);
		uint8_t val_a = (uint8_t)(orig ^ 0xaaU);
		uint8_t val_b = (uint8_t)(orig ^ 0x55U);
		if (val_a == orig)
			val_a ^= 0x01U;
		if (val_b == orig || val_b == val_a)
			val_b ^= 0x02U;

		volatile uint8_t *va = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
					    MAP_SHARED, fd1, (off_t)pg * PAGE_SZ);
		volatile uint8_t *vb = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
					    MAP_SHARED, fd1, (off_t)pg * PAGE_SZ);
		if (va == MAP_FAILED || vb == MAP_FAILED) {
			perror("mmap fslab writers");
			exit(1);
		}

		pthread_barrier_t bar;
		pthread_barrier_init(&bar, NULL, 2);
		atomic_int errors = 0;
		struct writer_ctx ca = {
			.vma = va, .byte_off = 0, .val = val_a,
			.enable_fail = have_failslab, .bar = &bar, .errors = &errors,
		};
		struct writer_ctx cb = {
			.vma = vb, .byte_off = 16, .val = val_b,
			.enable_fail = 0, .bar = &bar, .errors = &errors,
		};
		pthread_t ta, tb;
		pthread_create(&ta, NULL, concurrent_cow_writer, &ca);
		pthread_create(&tb, NULL, concurrent_cow_writer, &cb);
		pthread_join(ta, NULL);
		pthread_join(tb, NULL);
		pthread_barrier_destroy(&bar);

		munmap((void *)va, PAGE_SZ);
		munmap((void *)vb, PAGE_SZ);
		fsync(fd1);

		if (atomic_load(&errors) > 0) {
			printf("FAIL [cow_pmd_failslab_writers]: SIGBUS in round %d page %u\n", r, pg);
			failed = 1;
		} else {
			uint8_t got_a = v1[pg * PAGE_SZ + 0];
			uint8_t got_b = v1[pg * PAGE_SZ + 16];
			uint8_t got_c = v1[pg * PAGE_SZ + 32];
			if (got_a != val_a || got_b != val_b || got_c != orig) {
				printf("FAIL [cow_pmd_failslab_writers]: lost write round %d page %u: "
				       "off0=0x%02x(exp 0x%02x) off16=0x%02x(exp 0x%02x) off32=0x%02x(exp 0x%02x)\n",
				       r, pg, got_a, val_a, got_b, val_b, got_c, orig);
				failed = 1;
			}
			for (unsigned int p = 0; p < PMD_PAGES && !failed; p++) {
				if (p == pg)
					continue;
				if (v1[p * PAGE_SZ] != expected_byte(p, salt)) {
					printf("FAIL [cow_pmd_failslab_writers]: neighbor page %u corrupted\n", p);
					failed = 1;
				}
			}
		}

		if (!failed) {
			volatile uint8_t *v2 = mmap_pmd_aligned(fd2, PMD_SZ, PROT_READ);
			for (unsigned int p = 0; p < PMD_PAGES; p++) {
				if (v2[p * PAGE_SZ] != expected_byte(p, salt)) {
					printf("FAIL [cow_pmd_failslab_writers]: twin corrupted page %u\n", p);
					failed = 1;
					break;
				}
			}
			munmap((void *)v2, PMD_SZ);
		}

		munmap((void *)v1, PMD_SZ);
		close(fd1);
		close(fd2);

		struct file_expect ex[2];
		expect_init(&ex[0], "cow_pmd_failslab_writers", p1, PMD_SZ, salt);
		expect_write(&ex[0], (size_t)pg * PAGE_SZ + 0, 1, val_a);
		expect_write(&ex[0], (size_t)pg * PAGE_SZ + 16, 1, val_b);
		expect_init(&ex[1], "cow_pmd_failslab_writers", p2, PMD_SZ, salt);
		failed = settle_files(failed, r == rounds - 1, ex, 2);
	}

	long injected = 0;
	if (have_failslab) {
		long rem = read_sysfs_long("/sys/kernel/debug/failslab/times");
		injected = (rem >= 0) ? (start_times - rem) : -1;
		write_sysfs_str("/sys/kernel/debug/failslab/probability", "0");
		write_sysfs_str("/sys/kernel/debug/failslab/times", "0");
		write_sysfs_str("/sys/kernel/slab/radix_tree_node/failslab", "0");
		if (injected <= 0) {
			printf("FAIL [cow_pmd_failslab_writers]: failslab enabled but injected=%ld (expected >0)\n",
			       injected);
			failed = 1;
		}
	}

	printf("[cow_pmd_failslab_writers] rounds=%d failslab=%s injected=%ld\n",
	       rounds, have_failslab ? "on" : "off", injected);
	return case_result("cow_pmd_failslab_writers", failed);
}

static int have_failslab_support(void)
{
	return (access("/sys/kernel/debug/failslab/probability", W_OK) == 0 &&
		access("/sys/kernel/slab/radix_tree_node/failslab", W_OK) == 0);
}

static int configure_failslab(int ignore_gfp_wait, const char *times_str)
{
	if (write_sysfs_str("/sys/kernel/slab/radix_tree_node/failslab", "1") < 0 ||
	    write_sysfs_str("/sys/kernel/debug/failslab/cache-filter", "1") < 0 ||
	    write_sysfs_str("/sys/kernel/debug/failslab/ignore-gfp-wait",
			    ignore_gfp_wait ? "1" : "0") < 0 ||
	    write_sysfs_str("/sys/kernel/debug/failslab/task-filter", "1") < 0 ||
	    write_sysfs_str("/sys/kernel/debug/failslab/verbose", "0") < 0 ||
	    write_sysfs_str("/sys/kernel/debug/failslab/times", times_str) < 0 ||
	    write_sysfs_str("/sys/kernel/debug/failslab/probability", "100") < 0)
		return -1;
	return 0;
}

static void disable_failslab(void)
{
	write_sysfs_str("/sys/kernel/debug/failslab/probability", "0");
	write_sysfs_str("/sys/kernel/debug/failslab/times", "0");
	write_sysfs_str("/sys/kernel/slab/radix_tree_node/failslab", "0");
}

static void set_thread_make_it_fail(int enable)
{
	char fail_path[128];
	long tid = syscall(SYS_gettid);
	snprintf(fail_path, sizeof(fail_path), "/proc/self/task/%ld/make-it-fail", tid);
	write_sysfs_str(fail_path, enable ? "1" : "0");
}

static __attribute__((noinline)) int safe_write_byte(volatile uint8_t *addr, uint8_t val)
{
	g_jmp_armed = 1;
	if (sigsetjmp(g_jmp, 1) != 0)
		return -1;
	*addr = val;
	g_jmp_armed = 0;
	return 0;
}

static double elapsed_ms(struct timespec a, struct timespec b)
{
	return (double)(b.tv_sec - a.tv_sec) * 1000.0 +
	       (double)(b.tv_nsec - a.tv_nsec) / 1e6;
}

struct pmd_contender_ctx {
	int fd;
	unsigned int cow_pg;
	uint8_t salt;
	uint8_t new_val;
	atomic_int *stop;
	atomic_int *errors;
	atomic_long *faults;
};

static void *pmd_contender_thread(void *arg)
{
	struct pmd_contender_ctx *ctx = arg;
	volatile uint8_t *v = mmap_pmd_aligned(ctx->fd, PMD_SZ, PROT_READ);
	while (!atomic_load(ctx->stop)) {
		madvise((void *)v, PMD_SZ, MADV_DONTNEED);
		g_jmp_armed = 1;
		if (sigsetjmp(g_jmp, 1) != 0) {
			atomic_fetch_add(ctx->errors, 1);
			break;
		}
		uint8_t b0 = v[0];
		uint8_t bp = v[ctx->cow_pg * PAGE_SZ];
		g_jmp_armed = 0;
		uint8_t exp0 = expected_byte(0, ctx->salt);
		uint8_t expp = expected_byte(ctx->cow_pg, ctx->salt);
		if ((b0 != exp0 && !(ctx->cow_pg == 0 && b0 == ctx->new_val)) ||
		    (bp != expp && bp != ctx->new_val)) {
			atomic_fetch_add(ctx->errors, 1);
			break;
		}
		atomic_fetch_add(ctx->faults, 1);
	}
	munmap((void *)v, PMD_SZ);
	return NULL;
}

static int run_cow_pmd_pmd_contender_test(const char *dir)
{
	int have_fs = have_failslab_support();
	const long start_times = 100000;
	if (have_fs && configure_failslab(1, "100000") < 0) {
		printf("FAIL [cow_pmd_pmd_contender]: failed to configure failslab\n");
		return 1;
	}

	const int rounds = 16;
	const unsigned int offsets[] = { 0, 1, 64, 256, 511 };
	int failed = 0;
	long total_faults = 0;
	double max_ms = 0.0;

	for (int r = 0; r < rounds && !failed; r++) {
		char p1[256], p2[256];
		snprintf(p1, sizeof(p1), "%s/pmdcont_%d_a", dir, r);
		snprintf(p2, sizeof(p2), "%s/pmdcont_%d_b", dir, r);

		uint8_t salt = (uint8_t)(0x21 + r);
		int fd1 = create_file(p1, PMD_SZ, salt);
		int fd2 = clone_file(p2, fd1);

		volatile uint8_t *v1 = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ | PROT_WRITE);
		volatile uint8_t b0 = v1[0];
		(void)b0;
		if (get_vma_rss_kb((void *)v1) < 2048) {
			printf("FAIL [cow_pmd_pmd_contender]: round %d no initial PMD\n", r);
			failed = 1;
		}

		unsigned int pg = offsets[r % (sizeof(offsets) / sizeof(offsets[0]))];
		uint8_t new_val = (uint8_t)(expected_byte(pg, salt) ^ 0xffU);

		atomic_int stop = 0, errors = 0;
		atomic_long faults = 0;
		struct pmd_contender_ctx ctx = {
			.fd = fd1,
			.cow_pg = pg,
			.salt = salt,
			.new_val = new_val,
			.stop = &stop,
			.errors = &errors,
			.faults = &faults,
		};

		pthread_t th[4];
		for (int t = 0; t < 4; t++) {
			if (pthread_create(&th[t], NULL, pmd_contender_thread, &ctx) != 0) {
				perror("pthread_create pmd_contender");
				exit(1);
			}
		}

		while (atomic_load(&faults) < 32 && !atomic_load(&errors))
			sched_yield();

		volatile uint8_t *vc = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
					    MAP_SHARED, fd1, (off_t)pg * PAGE_SZ);
		if (vc == MAP_FAILED) {
			perror("mmap pmd_contender cow");
			exit(1);
		}

		struct timespec t0, t1;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		if (have_fs && r >= rounds / 2)
			set_thread_make_it_fail(1);
		if (safe_write_byte(vc, new_val) < 0) {
			printf("FAIL [cow_pmd_pmd_contender]: writer SIGBUS round %d page %u\n", r, pg);
			failed = 1;
		}
		if (have_fs && r >= rounds / 2)
			set_thread_make_it_fail(0);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		double ms = elapsed_ms(t0, t1);
		if (ms > max_ms)
			max_ms = ms;
		if (ms > 5000.0) {
			printf("FAIL [cow_pmd_pmd_contender]: possible livelock round %d (%.1f ms)\n",
			       r, ms);
			failed = 1;
		}

		munmap((void *)vc, PAGE_SZ);
		atomic_store(&stop, 1);
		for (int t = 0; t < 4; t++)
			pthread_join(th[t], NULL);
		total_faults += atomic_load(&faults);

		if (atomic_load(&errors) > 0) {
			printf("FAIL [cow_pmd_pmd_contender]: %d contender errors round %d\n",
			       atomic_load(&errors), r);
			failed = 1;
		}

		fsync(fd1);
		for (unsigned int p = 0; p < PMD_PAGES && !failed; p++) {
			uint8_t exp = (p == pg) ? new_val : expected_byte(p, salt);
			if (v1[p * PAGE_SZ] != exp) {
				printf("FAIL [cow_pmd_pmd_contender]: round %d page %u mismatch\n", r, p);
				failed = 1;
			}
		}
		if (!failed) {
			volatile uint8_t *v2 = mmap_pmd_aligned(fd2, PMD_SZ, PROT_READ);
			for (unsigned int p = 0; p < PMD_PAGES; p++) {
				if (v2[p * PAGE_SZ] != expected_byte(p, salt)) {
					printf("FAIL [cow_pmd_pmd_contender]: twin corrupted round %d page %u\n",
					       r, p);
					failed = 1;
					break;
				}
			}
			munmap((void *)v2, PMD_SZ);
		}

		munmap((void *)v1, PMD_SZ);
		close(fd1);
		close(fd2);

		struct file_expect ex[2];
		expect_init(&ex[0], "cow_pmd_pmd_contender", p1, PMD_SZ, salt);
		expect_write(&ex[0], (size_t)pg * PAGE_SZ, 1, new_val);
		expect_init(&ex[1], "cow_pmd_pmd_contender", p2, PMD_SZ, salt);
		failed = settle_files(failed, r == rounds - 1, ex, 2);
	}

	long injected = 0;
	if (have_fs) {
		long rem = read_sysfs_long("/sys/kernel/debug/failslab/times");
		injected = (rem >= 0) ? (start_times - rem) : -1;
		disable_failslab();
		if (injected <= 0) {
			printf("FAIL [cow_pmd_pmd_contender]: failslab injected=%ld (expected >0)\n",
			       injected);
			failed = 1;
		}
	}

	printf("[cow_pmd_pmd_contender] rounds=%d contender_faults=%ld max_ms=%.1f injected=%ld\n",
	       rounds, total_faults, max_ms, injected);
	return case_result("cow_pmd_pmd_contender", failed);
}

static __attribute__((noinline)) int safe_read_byte(volatile uint8_t *addr, uint8_t *out);

struct pipe_drain_ctx {
	int rfd;
	int wfd;
	uint8_t exp_byte;
	int delay_ms;
	void *probe_vma;
	pthread_barrier_t *bar;
	atomic_int *errors;
};

static void *pipe_drain_thread(void *arg)
{
	struct pipe_drain_ctx *ctx = arg;
	struct timespec ts = {
		.tv_sec = ctx->delay_ms / 1000,
		.tv_nsec = (long)(ctx->delay_ms % 1000) * 1000000L,
	};
	uint8_t buf[PAGE_SZ];

	pthread_barrier_wait(ctx->bar);
	nanosleep(&ts, NULL);

	/*
	 * Verify neither mmap_read_lock nor the faulting VMA's per-VMA read
	 * lock is held by the waiting CoW fault thread: toggling MADV_RANDOM /
	 * MADV_NORMAL on the faulting VMA itself requires both mmap_write_lock
	 * and vma_start_write(vma), so it would deadlock before draining the
	 * pipe if release_fault_lock() had not released the fault lock.
	 */
	if (ctx->probe_vma) {
		if (madvise(ctx->probe_vma, PAGE_SZ, MADV_RANDOM) != 0 ||
		    madvise(ctx->probe_vma, PAGE_SZ, MADV_NORMAL) != 0)
			atomic_fetch_add(ctx->errors, 1);
	}

	size_t done = 0;
	while (done < PAGE_SZ) {
		ssize_t n = read(ctx->rfd, buf + done, PAGE_SZ - done);
		if (n <= 0) {
			atomic_fetch_add(ctx->errors, 1);
			break;
		}
		done += (size_t)n;
	}
	if (done == PAGE_SZ) {
		for (size_t i = 0; i < PAGE_SZ; i++) {
			if (buf[i] != ctx->exp_byte) {
				atomic_fetch_add(ctx->errors, 1);
				break;
			}
		}
	}
	close(ctx->rfd);
	close(ctx->wfd);
	return NULL;
}

/*
 * Deterministically hold a folio reference across unmap_mapping_pages() via
 * vmsplice() (which pins the DAX folio in the pipe buffer via GUP until
 * drained) while a CoW write fault either downgrades the PMD entry to PTE
 * (full_pmd == 0 -> dax_downgrade_pmd_entry()) or replaces the PMD entry
 * directly (full_pmd == 1 -> dax_insert_entry()).  Covers both head-page and
 * tail-page pins, verifies the fault waits for the drain (elapsed >= 15 ms),
 * and proves the fault lock (mmap_lock / per-VMA lock) is dropped via probe_vma.
 */
static int run_cow_pmd_pinned_test(const char *name, const char *dir,
				   int full_pmd)
{
	const unsigned int pin_pages[] = { 0, 1 };
	int failed = 0;

	for (size_t i = 0; i < sizeof(pin_pages) / sizeof(pin_pages[0]) && !failed; i++) {
		unsigned int pin_pg = pin_pages[i];
		unsigned int cow_pg = full_pmd ? 0 : (pin_pg == 0 ? 7 : 0);
		char p1[256], p2[256];
		snprintf(p1, sizeof(p1), "%s/%s_%u_a", dir, name, pin_pg);
		snprintf(p2, sizeof(p2), "%s/%s_%u_b", dir, name, pin_pg);

		uint8_t salt = (uint8_t)((full_pmd ? 0xb4 : 0xa4) + i);
		int fd1 = create_file(p1, PMD_SZ, salt);
		int fd2 = clone_file(p2, fd1);

		volatile uint8_t *v1 = mmap_pmd_aligned(fd1, PMD_SZ,
							PROT_READ | PROT_WRITE);
		volatile uint8_t b0 = v1[0];
		(void)b0;
		long pmd_kb = get_vma_rss_kb((void *)v1);
		if (pmd_kb < 2048) {
			printf("FAIL [%s]: pin_pg=%u expected PMD (2048 kB), got %ld kB\n",
			       name, pin_pg, pmd_kb);
			failed = 1;
		}

		int pfd[2];
		if (pipe(pfd) < 0) {
			perror("pipe pinned");
			exit(1);
		}
		if (!failed) {
			struct iovec iov = {
				.iov_base = (void *)(v1 + (size_t)pin_pg * PAGE_SZ),
				.iov_len = PAGE_SZ,
			};
			ssize_t vn = vmsplice(pfd[1], &iov, 1, 0);
			if (vn != (ssize_t)PAGE_SZ) {
				printf("FAIL [%s]: pin_pg=%u vmsplice=%zd errno=%d\n",
				       name, pin_pg, vn, errno);
				failed = 1;
			}
		}

		volatile uint8_t *vc = NULL;
		if (!failed && !full_pmd) {
			vc = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
				  MAP_SHARED, fd1, (off_t)cow_pg * PAGE_SZ);
			if (vc == MAP_FAILED) {
				perror("mmap pinned cow");
				exit(1);
			}
		}

		uint8_t new_val = (uint8_t)(expected_byte(cow_pg, salt) ^ 0xffU);
		if (!failed) {
			pthread_barrier_t bar;
			pthread_barrier_init(&bar, NULL, 2);
			atomic_int pipe_errs = 0;
			volatile uint8_t *target = full_pmd ? &v1[0] : &vc[0];
			struct pipe_drain_ctx pctx = {
				.rfd = pfd[0],
				.wfd = pfd[1],
				.exp_byte = expected_byte(pin_pg, salt),
				.delay_ms = 25,
				.probe_vma = (void *)target,
				.bar = &bar,
				.errors = &pipe_errs,
			};
			pthread_t th;
			if (pthread_create(&th, NULL, pipe_drain_thread, &pctx) != 0) {
				perror("pthread_create pipe_drain");
				exit(1);
			}
			pthread_barrier_wait(&bar);

			struct timespec t0, t1;
			clock_gettime(CLOCK_MONOTONIC, &t0);
			if (safe_write_byte(target, new_val) < 0) {
				printf("FAIL [%s]: pin_pg=%u SIGBUS on CoW write\n",
				       name, pin_pg);
				failed = 1;
			}
			clock_gettime(CLOCK_MONOTONIC, &t1);
			double wait_ms = elapsed_ms(t0, t1);
			if (!failed && wait_ms < 15.0) {
				printf("FAIL [%s]: pin_pg=%u CoW did not wait for pin drain (%.1f ms < 15 ms)\n",
				       name, pin_pg, wait_ms);
				failed = 1;
			}

			pthread_join(th, NULL);
			pthread_barrier_destroy(&bar);
			if (atomic_load(&pipe_errs) > 0) {
				printf("FAIL [%s]: pin_pg=%u pipe drain/mmap probe error (%d)\n",
				       name, pin_pg, atomic_load(&pipe_errs));
				failed = 1;
			}
		} else {
			close(pfd[0]);
			close(pfd[1]);
		}

		if (vc)
			munmap((void *)vc, PAGE_SZ);
		fsync(fd1);

		if (!failed) {
			for (unsigned int p = 0; p < PMD_PAGES && !failed; p++) {
				uint8_t exp = (p == cow_pg) ? new_val : expected_byte(p, salt);
				if (v1[p * PAGE_SZ] != exp) {
					printf("FAIL [%s]: pin_pg=%u page %u got 0x%02x exp 0x%02x\n",
					       name, pin_pg, p, v1[p * PAGE_SZ], exp);
					failed = 1;
				}
			}
		}
		if (!failed) {
			volatile uint8_t *v2 = mmap_pmd_aligned(fd2, PMD_SZ, PROT_READ);
			for (unsigned int p = 0; p < PMD_PAGES; p++) {
				if (v2[p * PAGE_SZ] != expected_byte(p, salt)) {
					printf("FAIL [%s]: pin_pg=%u twin corrupted page %u\n",
					       name, pin_pg, p);
					failed = 1;
					break;
				}
			}
			munmap((void *)v2, PMD_SZ);
		}

		munmap((void *)v1, PMD_SZ);
		close(fd1);
		close(fd2);

		struct file_expect ex[2];
		expect_init(&ex[0], name, p1, PMD_SZ, salt);
		expect_write(&ex[0], (size_t)cow_pg * PAGE_SZ, 1, new_val);
		expect_init(&ex[1], name, p2, PMD_SZ, salt);
		failed = settle_files(failed,
				      i == sizeof(pin_pages) / sizeof(pin_pages[0]) - 1,
				      ex, 2);
	}

	return case_result(name, failed);
}

struct twin_cow_ctx {
	volatile uint8_t *target;
	uint8_t val;
	pthread_barrier_t *bar;
	double elapsed_ms;
	atomic_int *errors;
};

static void *twin_cow_writer_thread(void *arg)
{
	struct twin_cow_ctx *ctx = arg;
	struct timespec t0, t1;

	pthread_barrier_wait(ctx->bar);
	clock_gettime(CLOCK_MONOTONIC, &t0);
	if (safe_write_byte(ctx->target, ctx->val) < 0)
		atomic_fetch_add(ctx->errors, 1);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	ctx->elapsed_ms = elapsed_ms(t0, t1);
	return NULL;
}

/*
 * Both reflink twins map the same shared PMD (folio->share == 2) while a
 * vmsplice() pin holds a reference on a tail page.  Two threads concurrently
 * CoW-write both twins: the first decrements folio->share 2->1 and proceeds,
 * while the second must observe share == 1 under dax_folio_lock(), roll back,
 * and wait for the pin to drain instead of splitting the pinned compound folio.
 */
static int run_cow_pmd_twin_pinned_race_test(const char *dir)
{
	const int rounds = 8;
	int failed = 0;

	for (int r = 0; r < rounds && !failed; r++) {
		char p1[256], p2[256];
		snprintf(p1, sizeof(p1), "%s/twinpin_%d_a", dir, r);
		snprintf(p2, sizeof(p2), "%s/twinpin_%d_b", dir, r);

		uint8_t salt = (uint8_t)(0xc1 + r);
		int fd1 = create_file(p1, PMD_SZ, salt);
		int fd2 = clone_file(p2, fd1);

		volatile uint8_t *v1 = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ);
		volatile uint8_t *v2 = mmap_pmd_aligned(fd2, PMD_SZ, PROT_READ);
		volatile uint8_t b1 = v1[0];
		volatile uint8_t b2 = v2[0];
		(void)b1;
		(void)b2;
		long rss1 = get_vma_rss_kb((void *)v1);
		long rss2 = get_vma_rss_kb((void *)v2);
		if (rss1 < 2048 || rss2 < 2048) {
			printf("FAIL [cow_pmd_twin_pinned_race]: r=%d expected PMD on both twins, got %ld/%ld kB\n",
			       r, rss1, rss2);
			failed = 1;
		}

		int pfd[2];
		if (pipe(pfd) < 0) {
			perror("pipe twinpin");
			exit(1);
		}
		if (!failed) {
			struct iovec iov = {
				.iov_base = (void *)(v1 + PAGE_SZ),
				.iov_len = PAGE_SZ,
			};
			if (vmsplice(pfd[1], &iov, 1, 0) != (ssize_t)PAGE_SZ) {
				perror("vmsplice twinpin");
				failed = 1;
			}
		}

		unsigned int pg1 = 7, pg2 = 9;
		uint8_t val1 = (uint8_t)(expected_byte(pg1, salt) ^ 0xaaU);
		uint8_t val2 = (uint8_t)(expected_byte(pg2, salt) ^ 0x55U);
		volatile uint8_t *vc1 = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
					     MAP_SHARED, fd1, (off_t)pg1 * PAGE_SZ);
		volatile uint8_t *vc2 = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
					     MAP_SHARED, fd2, (off_t)pg2 * PAGE_SZ);
		if (vc1 == MAP_FAILED || vc2 == MAP_FAILED) {
			perror("mmap twinpin cow");
			exit(1);
		}

		if (!failed) {
			pthread_barrier_t bar;
			pthread_barrier_init(&bar, NULL, 3);
			atomic_int errs = 0;
			struct pipe_drain_ctx pctx = {
				.rfd = pfd[0],
				.wfd = pfd[1],
				.exp_byte = expected_byte(1, salt),
				.delay_ms = 25,
				.probe_vma = (void *)vc1,
				.bar = &bar,
				.errors = &errs,
			};
			struct twin_cow_ctx c1 = {
				.target = &vc1[0],
				.val = val1,
				.bar = &bar,
				.elapsed_ms = 0.0,
				.errors = &errs,
			};
			struct twin_cow_ctx c2 = {
				.target = &vc2[0],
				.val = val2,
				.bar = &bar,
				.elapsed_ms = 0.0,
				.errors = &errs,
			};
			pthread_t td, t1, t2;
			if (pthread_create(&td, NULL, pipe_drain_thread, &pctx) != 0 ||
			    pthread_create(&t1, NULL, twin_cow_writer_thread, &c1) != 0 ||
			    pthread_create(&t2, NULL, twin_cow_writer_thread, &c2) != 0) {
				perror("pthread_create twinpin");
				exit(1);
			}
			pthread_join(t1, NULL);
			pthread_join(t2, NULL);
			pthread_join(td, NULL);
			pthread_barrier_destroy(&bar);

			double max_w = c1.elapsed_ms > c2.elapsed_ms ? c1.elapsed_ms : c2.elapsed_ms;
			if (atomic_load(&errs) > 0) {
				printf("FAIL [cow_pmd_twin_pinned_race]: r=%d errors=%d\n",
				       r, atomic_load(&errs));
				failed = 1;
			} else if (max_w < 15.0) {
				printf("FAIL [cow_pmd_twin_pinned_race]: r=%d neither twin waited for pin drain (%.1f/%.1f ms)\n",
				       r, c1.elapsed_ms, c2.elapsed_ms);
				failed = 1;
			}
		} else {
			close(pfd[0]);
			close(pfd[1]);
		}

		munmap((void *)vc1, PAGE_SZ);
		munmap((void *)vc2, PAGE_SZ);
		fsync(fd1);
		fsync(fd2);

		if (!failed) {
			for (unsigned int p = 0; p < PMD_PAGES && !failed; p++) {
				uint8_t e1 = (p == pg1) ? val1 : expected_byte(p, salt);
				uint8_t e2 = (p == pg2) ? val2 : expected_byte(p, salt);
				if (v1[p * PAGE_SZ] != e1 || v2[p * PAGE_SZ] != e2) {
					printf("FAIL [cow_pmd_twin_pinned_race]: r=%d page %u mismatch\n",
					       r, p);
					failed = 1;
				}
			}
		}

		munmap((void *)v1, PMD_SZ);
		munmap((void *)v2, PMD_SZ);
		close(fd1);
		close(fd2);

		struct file_expect ex[2];
		expect_init(&ex[0], "cow_pmd_twin_pinned_race", p1, PMD_SZ, salt);
		expect_write(&ex[0], (size_t)pg1 * PAGE_SZ, 1, val1);
		expect_init(&ex[1], "cow_pmd_twin_pinned_race", p2, PMD_SZ, salt);
		expect_write(&ex[1], (size_t)pg2 * PAGE_SZ, 1, val2);
		failed = settle_files(failed, r == rounds - 1, ex, 2);
	}

	printf("[cow_pmd_twin_pinned_race] rounds=%d\n", rounds);
	return case_result("cow_pmd_twin_pinned_race", failed);
}

/*
 * Order-0 PTE CoW replace while pinned via vmsplice(): read-fault an order-0
 * PTE, pin it in a pipe, then write through the same VMA (hitting
 * wp_pfn_shared() -> xfs_filemap_pfn_mkwrite() -> dax_insert_entry() ->
 * VM_FAULT_RETRY).  Verifies the fault waits for the drain and drops
 * mmap_lock cleanly on retry.
 */
static int run_cow_pte_pinned_replace_test(const char *dir)
{
	char p1[256], p2[256];
	snprintf(p1, sizeof(p1), "%s/ptepin_a", dir);
	snprintf(p2, sizeof(p2), "%s/ptepin_b", dir);

	uint8_t salt = 0xd7;
	unsigned int pg = 3;
	int fd1 = create_file(p1, PMD_SZ, salt);
	int fd2 = clone_file(p2, fd1);
	int failed = 0;

	volatile uint8_t *v = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
				   MAP_SHARED, fd1, (off_t)pg * PAGE_SZ);
	if (v == MAP_FAILED) {
		perror("mmap ptepin");
		exit(1);
	}
	volatile uint8_t orig = v[0];
	if (orig != expected_byte(pg, salt)) {
		printf("FAIL [cow_pte_pinned_replace]: init got 0x%02x exp 0x%02x\n",
		       orig, expected_byte(pg, salt));
		failed = 1;
	}

	int pfd[2];
	if (pipe(pfd) < 0) {
		perror("pipe ptepin");
		exit(1);
	}
	if (!failed) {
		struct iovec iov = {
			.iov_base = (void *)v,
			.iov_len = PAGE_SZ,
		};
		if (vmsplice(pfd[1], &iov, 1, 0) != (ssize_t)PAGE_SZ) {
			perror("vmsplice ptepin");
			failed = 1;
		}
	}

	uint8_t new_val = (uint8_t)(expected_byte(pg, salt) ^ 0xeeU);
	if (!failed) {
		pthread_barrier_t bar;
		pthread_barrier_init(&bar, NULL, 2);
		atomic_int pipe_errs = 0;
		struct pipe_drain_ctx pctx = {
			.rfd = pfd[0],
			.wfd = pfd[1],
			.exp_byte = expected_byte(pg, salt),
			.delay_ms = 25,
			.probe_vma = (void *)v,
			.bar = &bar,
			.errors = &pipe_errs,
		};
		pthread_t th;
		if (pthread_create(&th, NULL, pipe_drain_thread, &pctx) != 0) {
			perror("pthread_create ptepin");
			exit(1);
		}
		pthread_barrier_wait(&bar);

		struct timespec t0, t1;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		if (safe_write_byte(&v[0], new_val) < 0) {
			printf("FAIL [cow_pte_pinned_replace]: SIGBUS on PTE CoW write\n");
			failed = 1;
		}
		clock_gettime(CLOCK_MONOTONIC, &t1);
		double wait_ms = elapsed_ms(t0, t1);
		if (!failed && wait_ms < 15.0) {
			printf("FAIL [cow_pte_pinned_replace]: PTE CoW did not wait for drain (%.1f ms < 15 ms)\n",
			       wait_ms);
			failed = 1;
		}

		pthread_join(th, NULL);
		pthread_barrier_destroy(&bar);
		if (atomic_load(&pipe_errs) > 0) {
			printf("FAIL [cow_pte_pinned_replace]: pipe drain/mmap probe error (%d)\n",
			       atomic_load(&pipe_errs));
			failed = 1;
		}
	} else {
		close(pfd[0]);
		close(pfd[1]);
	}

	fsync(fd1);
	if (!failed && v[0] != new_val) {
		printf("FAIL [cow_pte_pinned_replace]: got 0x%02x exp 0x%02x\n",
		       v[0], new_val);
		failed = 1;
	}
	munmap((void *)v, PAGE_SZ);

	if (!failed) {
		volatile uint8_t *v2 = mmap_pmd_aligned(fd2, PMD_SZ, PROT_READ);
		for (unsigned int p = 0; p < PMD_PAGES; p++) {
			if (v2[p * PAGE_SZ] != expected_byte(p, salt)) {
				printf("FAIL [cow_pte_pinned_replace]: twin corrupted page %u\n", p);
				failed = 1;
				break;
			}
		}
		munmap((void *)v2, PMD_SZ);
	}

	close(fd1);
	close(fd2);

	struct file_expect ex[2];
	expect_init(&ex[0], "cow_pte_pinned_replace", p1, PMD_SZ, salt);
	expect_write(&ex[0], (size_t)pg * PAGE_SZ, 1, new_val);
	expect_init(&ex[1], "cow_pte_pinned_replace", p2, PMD_SZ, salt);
	failed = settle_files(failed, 1, ex, 2);

	return case_result("cow_pte_pinned_replace", failed);
}

/*
 * Verify that a process blocked waiting on a permanently pinned folio:
 * (1) does not hold the DAX entry lock or XFS_MMAPLOCK (another process can
 *     read-fault the same PMD without entering D-state), and
 * (2) terminates cleanly on SIGKILL (WTERMSIG == SIGKILL, not SIGBUS),
 *     leaving the file and its reflink twin usable afterward.
 */
static int run_cow_pmd_pinned_killable_test(const char *dir)
{
	char p1[256], p2[256];
	snprintf(p1, sizeof(p1), "%s/killpin_a", dir);
	snprintf(p2, sizeof(p2), "%s/killpin_b", dir);

	uint8_t salt = 0xe9;
	unsigned int cow_pg = 7;
	int fd1 = create_file(p1, PMD_SZ, salt);
	int fd2 = clone_file(p2, fd1);
	int failed = 0;

	int ready_pipe[2];
	if (pipe(ready_pipe) < 0) {
		perror("pipe ready");
		exit(1);
	}

	pid_t pid = fork();
	if (pid < 0) {
		perror("fork killpin");
		exit(1);
	}
	if (pid == 0) {
		close(ready_pipe[0]);
		/* Restore default SIGBUS so any accidental VM_FAULT_SIGBUS shows up in WTERMSIG. */
		signal(SIGBUS, SIG_DFL);
		volatile uint8_t *v1 = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ);
		volatile uint8_t b0 = v1[0];
		(void)b0;

		int pfd[2];
		if (pipe(pfd) < 0)
			_exit(91);
		struct iovec iov = {
			.iov_base = (void *)(v1 + PAGE_SZ),
			.iov_len = PAGE_SZ,
		};
		if (vmsplice(pfd[1], &iov, 1, 0) != (ssize_t)PAGE_SZ)
			_exit(92);

		volatile uint8_t *vc = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
					    MAP_SHARED, fd1, (off_t)cow_pg * PAGE_SZ);
		if (vc == MAP_FAILED)
			_exit(93);

		uint8_t tok = 1;
		if (write(ready_pipe[1], &tok, 1) != 1)
			_exit(94);
		close(ready_pipe[1]);

		/* Blocks waiting on our own undrained vmsplice pin until SIGKILL. */
		vc[0] = (uint8_t)(expected_byte(cow_pg, salt) ^ 0xffU);
		_exit(95);
	}

	close(ready_pipe[1]);
	uint8_t tok = 0;
	if (read(ready_pipe[0], &tok, 1) != 1 || tok != 1) {
		printf("FAIL [cow_pmd_pinned_killable]: child failed to ready\n");
		failed = 1;
	}
	close(ready_pipe[0]);

	/* Give child time to enter dax_wait_busy_folio(). */
	struct timespec ts = { .tv_sec = 0, .tv_nsec = 40 * 1000000L };
	nanosleep(&ts, NULL);

	int status = 0;
	if (!failed) {
		pid_t w = waitpid(pid, &status, WNOHANG);
		if (w != 0) {
			printf("FAIL [cow_pmd_pinned_killable]: child exited prematurely (w=%d status=0x%x)\n",
			       (int)w, status);
			failed = 1;
		}
	}

	/*
	 * Another task must still be able to fault and read the PMD without
	 * blocking on the DAX entry lock while child sleeps in wait_busy_folio.
	 */
	if (!failed) {
		volatile uint8_t *vp = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ);
		uint8_t got0 = 0, got1 = 0;
		if (safe_read_byte(&vp[0], &got0) < 0 ||
		    safe_read_byte(&vp[PAGE_SZ], &got1) < 0 ||
		    got0 != expected_byte(0, salt) ||
		    got1 != expected_byte(1, salt)) {
			printf("FAIL [cow_pmd_pinned_killable]: parent PMD read failed while child waited\n");
			failed = 1;
		}
		munmap((void *)vp, PMD_SZ);
	}

	kill(pid, SIGKILL);
	if (waitpid(pid, &status, 0) != pid) {
		perror("waitpid killpin");
		failed = 1;
	} else if (!failed) {
		if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
			printf("FAIL [cow_pmd_pinned_killable]: expected SIGKILL, got status=0x%x\n",
			       status);
			failed = 1;
		}
	}

	/* Now child's pipe/pin is gone; verify subsequent CoW write succeeds cleanly. */
	uint8_t new_val = (uint8_t)(expected_byte(cow_pg, salt) ^ 0x3cU);
	if (!failed) {
		volatile uint8_t *vc = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
					    MAP_SHARED, fd1, (off_t)cow_pg * PAGE_SZ);
		if (vc == MAP_FAILED) {
			perror("mmap killpin post");
			exit(1);
		}
		if (safe_write_byte(&vc[0], new_val) < 0 || vc[0] != new_val) {
			printf("FAIL [cow_pmd_pinned_killable]: post-kill CoW write failed\n");
			failed = 1;
		}
		munmap((void *)vc, PAGE_SZ);
		fsync(fd1);

		volatile uint8_t *v1 = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ);
		volatile uint8_t *v2 = mmap_pmd_aligned(fd2, PMD_SZ, PROT_READ);
		for (unsigned int p = 0; p < PMD_PAGES && !failed; p++) {
			uint8_t e1 = (p == cow_pg) ? new_val : expected_byte(p, salt);
			uint8_t e2 = expected_byte(p, salt);
			if (v1[p * PAGE_SZ] != e1 || v2[p * PAGE_SZ] != e2) {
				printf("FAIL [cow_pmd_pinned_killable]: post-kill data mismatch page %u\n", p);
				failed = 1;
			}
		}
		munmap((void *)v1, PMD_SZ);
		munmap((void *)v2, PMD_SZ);
	}

	close(fd1);
	close(fd2);

	struct file_expect ex[2];
	expect_init(&ex[0], "cow_pmd_pinned_killable", p1, PMD_SZ, salt);
	expect_write(&ex[0], (size_t)cow_pg * PAGE_SZ, 1, new_val);
	expect_init(&ex[1], "cow_pmd_pinned_killable", p2, PMD_SZ, salt);
	failed = settle_files(failed, 1, ex, 2);

	return case_result("cow_pmd_pinned_killable", failed);
}

static volatile sig_atomic_t g_sigalrm_seen = 0;

static void sigalrm_handler(int sig)
{
	(void)sig;
	g_sigalrm_seen = 1;
}

/*
 * Kernel-mode copy_to_user() write fault (read(2) into a reflinked DAX mmap)
 * hitting a pinned PMD while a non-fatal SIGALRM becomes pending: arch
 * fault_signal_pending() ignores non-fatal signals for !user_mode faults, so
 * dax_wait_busy_folio() must sleep killably (not interruptibly) instead of
 * livelocking in the retry loop burning CPU.
 */
static int run_cow_pmd_pinned_uaccess_signal_test(const char *dir)
{
	char p1[256], p2[256];
	snprintf(p1, sizeof(p1), "%s/uasig_a", dir);
	snprintf(p2, sizeof(p2), "%s/uasig_b", dir);

	uint8_t salt = 0xf2;
	unsigned int cow_pg = 7;
	int fd1 = create_file(p1, PMD_SZ, salt);
	int fd2 = clone_file(p2, fd1);
	int failed = 0;

	volatile uint8_t *v1 = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ);
	volatile uint8_t b0 = v1[0];
	(void)b0;

	int pfd[2], src_pfd[2];
	if (pipe(pfd) < 0 || pipe(src_pfd) < 0) {
		perror("pipe uasig");
		exit(1);
	}
	struct iovec iov = {
		.iov_base = (void *)(v1 + PAGE_SZ),
		.iov_len = PAGE_SZ,
	};
	if (vmsplice(pfd[1], &iov, 1, 0) != (ssize_t)PAGE_SZ) {
		perror("vmsplice uasig");
		failed = 1;
	}

	uint8_t new_val = (uint8_t)(expected_byte(cow_pg, salt) ^ 0x77U);
	if (!failed && write(src_pfd[1], &new_val, 1) != 1) {
		perror("write src_pfd uasig");
		failed = 1;
	}

	volatile uint8_t *vc = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
				    MAP_SHARED, fd1, (off_t)cow_pg * PAGE_SZ);
	if (vc == MAP_FAILED) {
		perror("mmap uasig");
		exit(1);
	}

	if (!failed) {
		struct sigaction sa, old_sa;
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = sigalrm_handler;
		sigemptyset(&sa.sa_mask);
		g_sigalrm_seen = 0;
		sigaction(SIGALRM, &sa, &old_sa);

		pthread_barrier_t bar;
		pthread_barrier_init(&bar, NULL, 2);
		atomic_int pipe_errs = 0;
		struct pipe_drain_ctx pctx = {
			.rfd = pfd[0],
			.wfd = pfd[1],
			.exp_byte = expected_byte(1, salt),
			.delay_ms = 60,
			.probe_vma = (void *)vc,
			.bar = &bar,
			.errors = &pipe_errs,
		};
		pthread_t th;
		sigset_t alrm_mask, old_mask;
		sigemptyset(&alrm_mask);
		sigaddset(&alrm_mask, SIGALRM);
		/* Block SIGALRM in pipe_drain_thread so ITIMER_REAL always targets the faulting thread. */
		pthread_sigmask(SIG_BLOCK, &alrm_mask, &old_mask);
		if (pthread_create(&th, NULL, pipe_drain_thread, &pctx) != 0) {
			perror("pthread_create uasig");
			exit(1);
		}
		pthread_sigmask(SIG_SETMASK, &old_mask, NULL);
		pthread_barrier_wait(&bar);

		/* Fire a non-fatal SIGALRM 5 ms into the 60 ms pin window. */
		struct itimerval itv;
		memset(&itv, 0, sizeof(itv));
		itv.it_value.tv_usec = 5000;
		setitimer(ITIMER_REAL, &itv, NULL);

		struct timespec wt0, wt1, ct0, ct1;
		clock_gettime(CLOCK_MONOTONIC, &wt0);
		clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ct0);
		ssize_t nr = read(src_pfd[0], (void *)vc, 1);
		clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ct1);
		clock_gettime(CLOCK_MONOTONIC, &wt1);

		memset(&itv, 0, sizeof(itv));
		setitimer(ITIMER_REAL, &itv, NULL);
		sigaction(SIGALRM, &old_sa, NULL);

		pthread_join(th, NULL);
		pthread_barrier_destroy(&bar);

		double wall_ms = elapsed_ms(wt0, wt1);
		double cpu_ms = elapsed_ms(ct0, ct1);
		if (nr != 1) {
			printf("FAIL [cow_pmd_pinned_uaccess_signal]: read=%zd errno=%d\n",
			       nr, errno);
			failed = 1;
		} else if (wall_ms < 40.0) {
			printf("FAIL [cow_pmd_pinned_uaccess_signal]: did not wait (wall=%.1f ms)\n",
			       wall_ms);
			failed = 1;
		} else if (cpu_ms > 25.0) {
			printf("FAIL [cow_pmd_pinned_uaccess_signal]: spun on SIGALRM (cpu=%.1f ms, wall=%.1f ms)\n",
			       cpu_ms, wall_ms);
			failed = 1;
		} else if (!g_sigalrm_seen) {
			printf("FAIL [cow_pmd_pinned_uaccess_signal]: SIGALRM not delivered\n");
			failed = 1;
		} else if (atomic_load(&pipe_errs) > 0) {
			printf("FAIL [cow_pmd_pinned_uaccess_signal]: pipe/probe errors=%d\n",
			       atomic_load(&pipe_errs));
			failed = 1;
		}
		printf("[cow_pmd_pinned_uaccess_signal] wall=%.1f ms cpu=%.2f ms sigalrm=%d\n",
		       wall_ms, cpu_ms, (int)g_sigalrm_seen);
	} else {
		close(pfd[0]);
		close(pfd[1]);
	}

	close(src_pfd[0]);
	close(src_pfd[1]);
	munmap((void *)vc, PAGE_SZ);
	fsync(fd1);

	if (!failed) {
		volatile uint8_t *v2 = mmap_pmd_aligned(fd2, PMD_SZ, PROT_READ);
		for (unsigned int p = 0; p < PMD_PAGES && !failed; p++) {
			uint8_t e1 = (p == cow_pg) ? new_val : expected_byte(p, salt);
			uint8_t e2 = expected_byte(p, salt);
			if (v1[p * PAGE_SZ] != e1 || v2[p * PAGE_SZ] != e2) {
				printf("FAIL [cow_pmd_pinned_uaccess_signal]: data mismatch page %u\n", p);
				failed = 1;
			}
		}
		munmap((void *)v2, PMD_SZ);
	}

	munmap((void *)v1, PMD_SZ);
	close(fd1);
	close(fd2);

	struct file_expect ex[2];
	expect_init(&ex[0], "cow_pmd_pinned_uaccess_signal", p1, PMD_SZ, salt);
	expect_write(&ex[0], (size_t)cow_pg * PAGE_SZ, 1, new_val);
	expect_init(&ex[1], "cow_pmd_pinned_uaccess_signal", p2, PMD_SZ, salt);
	failed = settle_files(failed, 1, ex, 2);

	return case_result("cow_pmd_pinned_uaccess_signal", failed);
}

struct pwrite_ctx {
	int fd;
	off_t off;
	size_t len;
	uint8_t val;
	pthread_barrier_t *bar;
	atomic_int *errors;
};

static void *concurrent_pwrite_thread(void *arg)
{
	struct pwrite_ctx *ctx = arg;
	uint8_t *buf = malloc(ctx->len);
	if (!buf) {
		atomic_fetch_add(ctx->errors, 1);
		pthread_barrier_wait(ctx->bar);
		return NULL;
	}
	memset(buf, ctx->val, ctx->len);
	pthread_barrier_wait(ctx->bar);
	ssize_t n = pwrite(ctx->fd, buf, ctx->len, ctx->off);
	if (n != (ssize_t)ctx->len)
		atomic_fetch_add(ctx->errors, 1);
	free(buf);
	return NULL;
}

static int run_cow_pmd_concurrent_write2_test(const char *dir)
{
	int have_fs = have_failslab_support();
	const long start_times = 100000;
	if (have_fs && configure_failslab(1, "100000") < 0) {
		printf("FAIL [cow_pmd_concurrent_write2]: failed to configure failslab\n");
		return 1;
	}

	const int rounds = 24;
	const unsigned int offsets[] = { 0, 16, 128, 496 };
	const unsigned int span_pages = 16;
	int failed = 0;

	for (int r = 0; r < rounds && !failed; r++) {
		char p1[256], p2[256];
		snprintf(p1, sizeof(p1), "%s/pwrite_%d_a", dir, r);
		snprintf(p2, sizeof(p2), "%s/pwrite_%d_b", dir, r);

		uint8_t salt = (uint8_t)(0x50 + r);
		int fd1 = create_file(p1, PMD_SZ, salt);
		int fd2 = clone_file(p2, fd1);

		volatile uint8_t *v1 = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ | PROT_WRITE);
		volatile uint8_t b0 = v1[0];
		(void)b0;
		/*
		 * Unmap v1 before starting pwrite(2): the shared PMD entry
		 * remains in mapping->i_pages, while avoiding a pre-existing
		 * WARN_ON_ONCE in dax_iomap_iter() -> invalidate_inode_pages2_range()
		 * which calls dax_invalidate_mapping_entry_sync() without
		 * unmapping active VMAs first.
		 */
		munmap((void *)v1, PMD_SZ);

		unsigned int pg = offsets[r % (sizeof(offsets) / sizeof(offsets[0]))];
		uint8_t val_w = (uint8_t)(0xa5U ^ (uint8_t)r);
		uint8_t val_m = (uint8_t)(0x3cU ^ (uint8_t)r);
		if (val_w == expected_byte(pg, salt))
			val_w ^= 0x01U;
		if (val_m == expected_byte(pg, salt) || val_m == val_w)
			val_m ^= 0x02U;

		volatile uint8_t *vc = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
					    MAP_SHARED, fd1, (off_t)pg * PAGE_SZ);
		if (vc == MAP_FAILED) {
			perror("mmap pwrite race");
			exit(1);
		}

		pthread_barrier_t bar;
		pthread_barrier_init(&bar, NULL, 2);
		atomic_int errors = 0;
		struct pwrite_ctx pw = {
			.fd = fd1,
			.off = (off_t)(pg + 1) * PAGE_SZ,
			.len = (span_pages - 1) * PAGE_SZ,
			.val = val_w,
			.bar = &bar,
			.errors = &errors,
		};
		struct writer_ctx mw = {
			.vma = vc,
			.byte_off = 0,
			.val = val_m,
			.enable_fail = (have_fs && r >= rounds / 2),
			.bar = &bar,
			.errors = &errors,
		};
		pthread_t tw, tm;
		pthread_create(&tw, NULL, concurrent_pwrite_thread, &pw);
		pthread_create(&tm, NULL, concurrent_cow_writer, &mw);
		pthread_join(tw, NULL);
		pthread_join(tm, NULL);
		pthread_barrier_destroy(&bar);

		munmap((void *)vc, PAGE_SZ);
		fsync(fd1);

		v1 = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ);
		if (atomic_load(&errors) > 0) {
			printf("FAIL [cow_pmd_concurrent_write2]: round %d errors=%d\n",
			       r, atomic_load(&errors));
			failed = 1;
		} else {
			/* Verify via both mmap and pread */
			uint8_t buf[PAGE_SZ];
			for (unsigned int p = 0; p < PMD_PAGES && !failed; p++) {
				uint8_t mv = v1[p * PAGE_SZ];
				if (pread(fd1, buf, PAGE_SZ, (off_t)p * PAGE_SZ) != (ssize_t)PAGE_SZ) {
					printf("FAIL [cow_pmd_concurrent_write2]: pread failed round %d page %u\n",
					       r, p);
					failed = 1;
					break;
				}
				if (mv != buf[0]) {
					printf("FAIL [cow_pmd_concurrent_write2]: mmap/pread diverged round %d page %u: 0x%02x vs 0x%02x\n",
					       r, p, mv, buf[0]);
					failed = 1;
					break;
				}
				if (p == pg) {
					if (mv != val_m) {
						printf("FAIL [cow_pmd_concurrent_write2]: mmap cow page %u bad byte 0x%02x (exp 0x%02x)\n",
						       p, mv, val_m);
						failed = 1;
					}
				} else if (p > pg && p < pg + span_pages) {
					if (mv != val_w || buf[512] != val_w || buf[PAGE_SZ - 1] != val_w) {
						printf("FAIL [cow_pmd_concurrent_write2]: pwrite page %u corrupted (round %d): 0x%02x/0x%02x/0x%02x exp 0x%02x\n",
						       p, r, mv, buf[512], buf[PAGE_SZ - 1], val_w);
						failed = 1;
					}
				} else {
					uint8_t exp = expected_byte(p, salt);
					if (mv != exp) {
						printf("FAIL [cow_pmd_concurrent_write2]: untouched page %u corrupted (round %d): 0x%02x exp 0x%02x\n",
						       p, r, mv, exp);
						failed = 1;
					}
				}
			}
		}

		if (!failed) {
			volatile uint8_t *v2 = mmap_pmd_aligned(fd2, PMD_SZ, PROT_READ);
			for (unsigned int p = 0; p < PMD_PAGES; p++) {
				if (v2[p * PAGE_SZ] != expected_byte(p, salt)) {
					printf("FAIL [cow_pmd_concurrent_write2]: twin corrupted round %d page %u\n",
					       r, p);
					failed = 1;
					break;
				}
			}
			munmap((void *)v2, PMD_SZ);
		}

		munmap((void *)v1, PMD_SZ);
		close(fd1);
		close(fd2);

		struct file_expect ex[2];
		expect_init(&ex[0], "cow_pmd_concurrent_write2", p1, PMD_SZ, salt);
		expect_write(&ex[0], (size_t)pg * PAGE_SZ, 1, val_m);
		expect_write(&ex[0], pw.off, pw.len, val_w);
		expect_init(&ex[1], "cow_pmd_concurrent_write2", p2, PMD_SZ, salt);
		failed = settle_files(failed, r == rounds - 1, ex, 2);
	}

	long injected = 0;
	if (have_fs) {
		long rem = read_sysfs_long("/sys/kernel/debug/failslab/times");
		injected = (rem >= 0) ? (start_times - rem) : -1;
		disable_failslab();
		if (injected <= 0) {
			printf("FAIL [cow_pmd_concurrent_write2]: failslab injected=%ld (expected >0)\n",
			       injected);
			failed = 1;
		}
	}

	printf("[cow_pmd_concurrent_write2] rounds=%d failslab=%s injected=%ld\n",
	       rounds, have_fs ? "on" : "off", injected);
	return case_result("cow_pmd_concurrent_write2", failed);
}

static int run_cow_pmd_edge_offsets_and_hi_pmd_test(const char *dir)
{
	int have_fs = have_failslab_support();
	const long start_times = 100000;
	if (have_fs && configure_failslab(1, "100000") < 0) {
		printf("FAIL [cow_pmd_edge_hi]: failed to configure failslab\n");
		return 1;
	}

	int failed = 0;

	/* Part A: 2 MiB file XArray boundary offsets with failslab */
	const unsigned int lo_offsets[] = { 0, 31, 32, 63, 64, 65, 511 };
	for (size_t i = 0; i < sizeof(lo_offsets) / sizeof(lo_offsets[0]) && !failed; i++) {
		char p1[256], p2[256];
		unsigned int pg = lo_offsets[i];
		snprintf(p1, sizeof(p1), "%s/edge_lo_%u_a", dir, pg);
		snprintf(p2, sizeof(p2), "%s/edge_lo_%u_b", dir, pg);

		uint8_t salt = (uint8_t)(0x11 + i);
		int fd1 = create_file(p1, PMD_SZ, salt);
		int fd2 = clone_file(p2, fd1);
		volatile uint8_t *v1 = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ | PROT_WRITE);
		volatile uint8_t b0 = v1[0];
		(void)b0;

		volatile uint8_t *vc = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
					    MAP_SHARED, fd1, (off_t)pg * PAGE_SZ);
		uint8_t new_val = (uint8_t)(expected_byte(pg, salt) ^ 0xffU);
		if (have_fs)
			set_thread_make_it_fail(1);
		if (safe_write_byte(vc, new_val) < 0) {
			printf("FAIL [cow_pmd_edge_hi]: SIGBUS lo offset %u\n", pg);
			failed = 1;
		}
		if (have_fs)
			set_thread_make_it_fail(0);
		munmap((void *)vc, PAGE_SZ);
		fsync(fd1);

		for (unsigned int p = 0; p < PMD_PAGES && !failed; p++) {
			uint8_t exp = (p == pg) ? new_val : expected_byte(p, salt);
			if (v1[p * PAGE_SZ] != exp) {
				printf("FAIL [cow_pmd_edge_hi]: lo offset %u mismatch at page %u\n", pg, p);
				failed = 1;
			}
		}
		if (!failed) {
			volatile uint8_t *v2 = mmap_pmd_aligned(fd2, PMD_SZ, PROT_READ);
			for (unsigned int p = 0; p < PMD_PAGES; p++) {
				if (v2[p * PAGE_SZ] != expected_byte(p, salt)) {
					printf("FAIL [cow_pmd_edge_hi]: lo twin corrupted at page %u\n", p);
					failed = 1;
					break;
				}
			}
			munmap((void *)v2, PMD_SZ);
		}
		munmap((void *)v1, PMD_SZ);
		close(fd1);
		close(fd2);

		struct file_expect ex[2];
		expect_init(&ex[0], "cow_pmd_edge_hi", p1, PMD_SZ, salt);
		expect_write(&ex[0], (size_t)pg * PAGE_SZ, 1, new_val);
		expect_init(&ex[1], "cow_pmd_edge_hi", p2, PMD_SZ, salt);
		failed = settle_files(failed,
				      i == sizeof(lo_offsets) / sizeof(lo_offsets[0]) - 1,
				      ex, 2);
	}

	/* Part B: 4 MiB file downgrading 2nd PMD [512..1023] while 1st PMD [0..511] stays intact */
	const unsigned int hi_offsets[] = { 512, 513, 544, 576, 1023 };
	const size_t len4m = 2 * PMD_SZ;
	const unsigned int pages4m = 2 * PMD_PAGES;
	for (size_t i = 0; i < sizeof(hi_offsets) / sizeof(hi_offsets[0]) && !failed; i++) {
		for (int fault_lo = 1; fault_lo >= 0 && !failed; fault_lo--) {
			char p1[256], p2[256];
			unsigned int pg = hi_offsets[i];
			snprintf(p1, sizeof(p1), "%s/edge_hi_%u_%d_a", dir, pg, fault_lo);
			snprintf(p2, sizeof(p2), "%s/edge_hi_%u_%d_b", dir, pg, fault_lo);

			uint8_t salt = (uint8_t)(0x60 + i * 2 + fault_lo);
			int fd1 = create_file(p1, len4m, salt);
			int fd2 = clone_file(p2, fd1);
			volatile uint8_t *v1 = mmap_pmd_aligned(fd1, len4m, PROT_READ | PROT_WRITE);
			if (fault_lo) {
				volatile uint8_t x = v1[0];
				(void)x;
			}
			volatile uint8_t y = v1[PMD_SZ];
			(void)y;
			long rss = get_vma_rss_kb((void *)v1);
			long min_rss = fault_lo ? 4096 : 2048;
			if (rss < min_rss) {
				printf("FAIL [cow_pmd_edge_hi]: expected >=%ld kB RSS, got %ld kB\n",
				       min_rss, rss);
				failed = 1;
			}

			volatile uint8_t *vc = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
						    MAP_SHARED, fd1, (off_t)pg * PAGE_SZ);
			uint8_t new_val = (uint8_t)(expected_byte(pg, salt) ^ 0xffU);
			if (have_fs)
				set_thread_make_it_fail(1);
			if (safe_write_byte(vc, new_val) < 0) {
				printf("FAIL [cow_pmd_edge_hi]: SIGBUS hi offset %u (fault_lo=%d)\n",
				       pg, fault_lo);
				failed = 1;
			}
			if (have_fs)
				set_thread_make_it_fail(0);
			munmap((void *)vc, PAGE_SZ);
			fsync(fd1);

			for (unsigned int p = 0; p < pages4m && !failed; p++) {
				uint8_t exp = (p == pg) ? new_val : expected_byte(p, salt);
				if (v1[p * PAGE_SZ] != exp) {
					printf("FAIL [cow_pmd_edge_hi]: hi offset %u (fault_lo=%d) mismatch page %u\n",
					       pg, fault_lo, p);
					failed = 1;
				}
			}
			if (!failed) {
				volatile uint8_t *v2 = mmap_pmd_aligned(fd2, len4m, PROT_READ);
				for (unsigned int p = 0; p < pages4m; p++) {
					if (v2[p * PAGE_SZ] != expected_byte(p, salt)) {
						printf("FAIL [cow_pmd_edge_hi]: hi twin corrupted at page %u\n", p);
						failed = 1;
						break;
					}
				}
				munmap((void *)v2, len4m);
			}
			munmap((void *)v1, len4m);
			close(fd1);
			close(fd2);

			struct file_expect ex[2];
			expect_init(&ex[0], "cow_pmd_edge_hi", p1, len4m, salt);
			expect_write(&ex[0], (size_t)pg * PAGE_SZ, 1, new_val);
			expect_init(&ex[1], "cow_pmd_edge_hi", p2, len4m, salt);
			failed = settle_files(failed,
					      i == sizeof(hi_offsets) / sizeof(hi_offsets[0]) - 1 &&
					      fault_lo == 0,
					      ex, 2);
		}
	}

	long injected = 0;
	if (have_fs) {
		long rem = read_sysfs_long("/sys/kernel/debug/failslab/times");
		injected = (rem >= 0) ? (start_times - rem) : -1;
		disable_failslab();
		if (injected <= 0) {
			printf("FAIL [cow_pmd_edge_hi]: failslab injected=%ld (expected >0)\n", injected);
			failed = 1;
		}
	}

	printf("[cow_pmd_edge_hi] lo_cases=7 hi_cases=10 failslab=%s injected=%ld\n",
	       have_fs ? "on" : "off", injected);
	return case_result("cow_pmd_edge_hi", failed);
}

static int run_cow_pmd_fatal_oom_rollback_test(const char *dir)
{
	if (!have_failslab_support()) {
		printf("[cow_pmd_fatal_oom_rollback] SKIP (no failslab)\n");
		return 0;
	}

	const unsigned int offsets[] = { 0, 1, 64, 511 };
	int failed = 0;
	long total_injected = 0;

	for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]) && !failed; i++) {
		char p1[256], p2[256];
		unsigned int pg = offsets[i];
		snprintf(p1, sizeof(p1), "%s/oomrb_%u_a", dir, pg);
		snprintf(p2, sizeof(p2), "%s/oomrb_%u_b", dir, pg);

		uint8_t salt = (uint8_t)(0xc0 + i);
		int fd1 = create_file(p1, PMD_SZ, salt);
		int fd2 = clone_file(p2, fd1);

		volatile uint8_t *v1 = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ | PROT_WRITE);
		volatile uint8_t b0 = v1[0];
		(void)b0;
		if (get_vma_rss_kb((void *)v1) < 2048) {
			printf("FAIL [cow_pmd_fatal_oom_rollback]: no initial PMD for pg=%u\n", pg);
			failed = 1;
		}

		volatile uint8_t *vc = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
					    MAP_SHARED, fd1, (off_t)pg * PAGE_SZ);
		if (vc == MAP_FAILED) {
			perror("mmap oomrb");
			exit(1);
		}

		int pfd[2];
		if (pipe(pfd) < 0) {
			perror("pipe");
			exit(1);
		}
		uint8_t new_val = (uint8_t)(expected_byte(pg, salt) ^ 0xffU);
		if (write(pfd[1], &new_val, 1) != 1) {
			perror("pipe write");
			exit(1);
		}

		/*
		 * ignore-gfp-wait=0 fails both GFP_NOWAIT in xas_try_split()
		 * and GFP_KERNEL in xas_nomem(), triggering the fatal-OOM
		 * rollback path. Using read(pipe) faults inside kernel
		 * copy_to_user() so VM_FAULT_OOM returns -EFAULT cleanly
		 * without invoking the global OOM killer.
		 */
		const long start_times = 10;
		if (configure_failslab(0, "10") < 0) {
			printf("FAIL [cow_pmd_fatal_oom_rollback]: configure failslab failed\n");
			failed = 1;
		} else {
			set_thread_make_it_fail(1);
			errno = 0;
			ssize_t nr = read(pfd[0], (void *)vc, 1);
			int saved_errno = errno;
			set_thread_make_it_fail(0);

			long rem = read_sysfs_long("/sys/kernel/debug/failslab/times");
			long inj = (rem >= 0) ? (start_times - rem) : -1;
			disable_failslab();
			total_injected += inj;

			if (nr != -1 || saved_errno != EFAULT || inj < 2) {
				printf("FAIL [cow_pmd_fatal_oom_rollback]: pg=%u nr=%zd errno=%d inj=%ld (expected -1/EFAULT/>=2)\n",
				       pg, nr, saved_errno, inj);
				failed = 1;
			}
		}

		close(pfd[0]);
		close(pfd[1]);

		/* Verify PMD entry was rolled back intact and data is unchanged */
		if (!failed) {
			volatile uint8_t rb0 = v1[0];
			(void)rb0;
			long rb_rss = get_vma_rss_kb((void *)v1);
			if (rb_rss < 2048) {
				printf("FAIL [cow_pmd_fatal_oom_rollback]: pg=%u post-rollback RSS=%ld kB (expected >=2048)\n",
				       pg, rb_rss);
				failed = 1;
			}
			for (unsigned int p = 0; p < PMD_PAGES && !failed; p++) {
				if (v1[p * PAGE_SZ] != expected_byte(p, salt)) {
					printf("FAIL [cow_pmd_fatal_oom_rollback]: pg=%u rollback corrupted page %u\n",
					       pg, p);
					failed = 1;
				}
			}
		}

		/* Now retry the 4K CoW write without fault injection and verify clean success */
		if (!failed) {
			if (safe_write_byte(vc, new_val) < 0) {
				printf("FAIL [cow_pmd_fatal_oom_rollback]: pg=%u retry SIGBUS\n", pg);
				failed = 1;
			}
			fsync(fd1);
			for (unsigned int p = 0; p < PMD_PAGES && !failed; p++) {
				uint8_t exp = (p == pg) ? new_val : expected_byte(p, salt);
				if (v1[p * PAGE_SZ] != exp) {
					printf("FAIL [cow_pmd_fatal_oom_rollback]: pg=%u post-retry mismatch page %u\n",
					       pg, p);
					failed = 1;
				}
			}
			volatile uint8_t *v2 = mmap_pmd_aligned(fd2, PMD_SZ, PROT_READ);
			for (unsigned int p = 0; p < PMD_PAGES && !failed; p++) {
				if (v2[p * PAGE_SZ] != expected_byte(p, salt)) {
					printf("FAIL [cow_pmd_fatal_oom_rollback]: pg=%u twin corrupted page %u\n",
					       pg, p);
					failed = 1;
				}
			}
			munmap((void *)v2, PMD_SZ);
		}

		munmap((void *)vc, PAGE_SZ);
		munmap((void *)v1, PMD_SZ);
		close(fd1);
		close(fd2);

		struct file_expect ex[2];
		expect_init(&ex[0], "cow_pmd_fatal_oom_rollback", p1, PMD_SZ, salt);
		expect_write(&ex[0], (size_t)pg * PAGE_SZ, 1, new_val);
		expect_init(&ex[1], "cow_pmd_fatal_oom_rollback", p2, PMD_SZ, salt);
		failed = settle_files(failed,
				      i == sizeof(offsets) / sizeof(offsets[0]) - 1,
				      ex, 2);
	}

	printf("[cow_pmd_fatal_oom_rollback] cases=4 total_injected=%ld\n", total_injected);
	return case_result("cow_pmd_fatal_oom_rollback", failed);
}

static int have_fail_page_alloc_support(void)
{
	return access("/sys/kernel/debug/fail_page_alloc/probability", W_OK) == 0;
}

static int configure_fail_page_alloc(const char *times_str, unsigned long space_pages)
{
	char space_buf[32];
	snprintf(space_buf, sizeof(space_buf), "%lu", space_pages);
	if (write_sysfs_str("/sys/kernel/debug/fail_page_alloc/ignore-gfp-highmem", "0") < 0 ||
	    write_sysfs_str("/sys/kernel/debug/fail_page_alloc/ignore-gfp-wait", "0") < 0 ||
	    write_sysfs_str("/sys/kernel/debug/fail_page_alloc/min-order", "0") < 0 ||
	    write_sysfs_str("/sys/kernel/debug/fail_page_alloc/task-filter", "1") < 0 ||
	    write_sysfs_str("/sys/kernel/debug/fail_page_alloc/verbose", "0") < 0 ||
	    write_sysfs_str("/sys/kernel/debug/fail_page_alloc/space", space_buf) < 0 ||
	    write_sysfs_str("/sys/kernel/debug/fail_page_alloc/times", times_str) < 0 ||
	    write_sysfs_str("/sys/kernel/debug/fail_page_alloc/probability", "100") < 0)
		return -1;
	return 0;
}

static void disable_fail_page_alloc(void)
{
	write_sysfs_str("/sys/kernel/debug/fail_page_alloc/probability", "0");
	write_sysfs_str("/sys/kernel/debug/fail_page_alloc/times", "0");
	write_sysfs_str("/sys/kernel/debug/fail_page_alloc/space", "0");
}

static __attribute__((noinline)) int safe_read_byte(volatile uint8_t *addr, uint8_t *out)
{
	g_jmp_armed = 1;
	if (sigsetjmp(g_jmp, 1) != 0)
		return -1;
	*out = *addr;
	g_jmp_armed = 0;
	return 0;
}

/*
 * Reproduces failed PTE CoW write fault (VM_FAULT_OOM in
 * vmf_insert_page_mkwrite() -> get_locked_pte() -> pte_alloc_one())
 * after dax_insert_entry() has already installed the CoW PFN and XFS
 * cancels/frees the CoW block. Subsequent shared reads must not SIGBUS
 * on a stale freed CoW entry.
 */
static int run_cow_pte_oom_stale_entry_test(const char *dir)
{
	if (!have_fail_page_alloc_support()) {
		printf("[cow_pte_oom_stale_entry] SKIP (no fail_page_alloc)\n");
		return 0;
	}

	int failed = 0;
	long total_injected = 0;
	long oom_hits = 0;

	/*
	 * mode 0: existing shared PTE entry; mode 1: existing shared PMD entry.
	 * Sweep space_pages=0..3 so we skip __do_fault()'s prealloc_pte
	 * (allocation #0) and fail pte_alloc_one() inside
	 * vmf_insert_page_mkwrite() -> get_locked_pte() (allocation #1+).
	 */
	for (int mode = 0; mode <= 1 && !failed; mode++) {
		for (unsigned long sp = 0; sp <= 3 && !failed; sp++) {
		char p1[256], p2[256];
		snprintf(p1, sizeof(p1), "%s/ptoom_%d_%lu_a", dir, mode, sp);
		snprintf(p2, sizeof(p2), "%s/ptoom_%d_%lu_b", dir, mode, sp);

		uint8_t salt = (uint8_t)(0xe1 + mode * 4 + sp);
		unsigned int pg = mode ? 7 : 3;
		int fd1 = create_file(p1, PMD_SZ, salt);
		int fd2 = clone_file(p2, fd1);

		/* Pre-populate mapping->i_pages with either a shared PTE or shared PMD */
		if (mode == 0) {
			volatile uint8_t *v_init = mmap(NULL, PAGE_SZ, PROT_READ,
							MAP_SHARED, fd1, (off_t)pg * PAGE_SZ);
			if (v_init == MAP_FAILED) {
				perror("mmap ptoom init pte");
				exit(1);
			}
			volatile uint8_t b = v_init[0];
			(void)b;
			munmap((void *)v_init, PAGE_SZ);
		} else {
			volatile uint8_t *v_init = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ);
			volatile uint8_t b = v_init[0];
			(void)b;
			munmap((void *)v_init, PMD_SZ);
		}

		/*
		 * Reserve a 4 MiB PMD-aligned VA range. Faulting the 2nd 2 MiB
		 * half populates PGD/P4D/PUD/PMD tables while leaving the 1st
		 * 2 MiB slot pmd_none, so a 4K MAP_SHARED VMA placed there
		 * requires pte_alloc_one() inside vmf_insert_page_mkwrite().
		 */
		size_t reserve = 3 * PMD_SZ;
		void *raw = mmap(NULL, reserve, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (raw == MAP_FAILED) {
			perror("mmap ptoom reserve");
			exit(1);
		}
		uintptr_t base = ((uintptr_t)raw + PMD_SZ - 1) & ~(PMD_SZ - 1);
		volatile uint8_t *anchor = mmap((void *)(base + PMD_SZ), PAGE_SZ,
						PROT_READ | PROT_WRITE,
						MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
		if (anchor == MAP_FAILED) {
			perror("mmap ptoom anchor");
			exit(1);
		}
		anchor[0] = 0x11;

		volatile uint8_t *vc = mmap((void *)base, PAGE_SZ, PROT_READ | PROT_WRITE,
					    MAP_SHARED | MAP_FIXED, fd1, (off_t)pg * PAGE_SZ);
		if (vc == MAP_FAILED) {
			perror("mmap ptoom vc");
			exit(1);
		}

		int pfd[2];
		if (pipe(pfd) < 0) {
			perror("pipe ptoom");
			exit(1);
		}
		uint8_t new_val = (uint8_t)(expected_byte(pg, salt) ^ 0xffU);
		if (write(pfd[1], &new_val, 1) != 1) {
			perror("pipe write ptoom");
			exit(1);
		}

		const long start_times = 10;
		int fault_failed = 0;
		if (configure_fail_page_alloc("10", sp) < 0) {
			printf("FAIL [cow_pte_oom_stale_entry]: configure fail_page_alloc failed\n");
			failed = 1;
		} else {
			set_thread_make_it_fail(1);
			errno = 0;
			ssize_t nr = read(pfd[0], (void *)vc, 1);
			int saved_errno = errno;
			set_thread_make_it_fail(0);

			long rem = read_sysfs_long("/sys/kernel/debug/fail_page_alloc/times");
			long inj = (rem >= 0) ? (start_times - rem) : -1;
			disable_fail_page_alloc();
			total_injected += inj;

			if (nr == -1 && saved_errno == EFAULT && inj >= 1) {
				fault_failed = 1;
				oom_hits++;
			} else if (nr != 1) {
				printf("FAIL [cow_pte_oom_stale_entry]: mode=%d sp=%lu unexpected nr=%zd errno=%d inj=%ld\n",
				       mode, sp, nr, saved_errno, inj);
				failed = 1;
			}
		}

		close(pfd[0]);
		close(pfd[1]);
		munmap(raw, reserve);

		/* Now perform a shared read fault on the same page: must NOT SIGBUS! */
		if (!failed) {
			volatile uint8_t *vr = mmap(NULL, PAGE_SZ, PROT_READ,
						    MAP_SHARED, fd1, (off_t)pg * PAGE_SZ);
			if (vr == MAP_FAILED) {
				perror("mmap ptoom read");
				exit(1);
			}
			uint8_t got = 0;
			uint8_t exp = fault_failed ? expected_byte(pg, salt) : new_val;
			if (safe_read_byte(vr, &got) < 0) {
				printf("FAIL [cow_pte_oom_stale_entry]: mode=%d sp=%lu SIGBUS on shared read after failed CoW OOM!\n",
				       mode, sp);
				failed = 1;
			} else if (got != exp) {
				printf("FAIL [cow_pte_oom_stale_entry]: mode=%d sp=%lu read mismatch got=0x%02x exp=0x%02x\n",
				       mode, sp, got, exp);
				failed = 1;
			}
			munmap((void *)vr, PAGE_SZ);
		}

		/* Verify full file + twin + subsequent CoW write succeed cleanly */
		if (!failed) {
			volatile uint8_t *v1 = mmap_pmd_aligned(fd1, PMD_SZ, PROT_READ | PROT_WRITE);
			for (unsigned int p = 0; p < PMD_PAGES && !failed; p++) {
				uint8_t got = 0;
				uint8_t exp = (!fault_failed && p == pg) ? new_val : expected_byte(p, salt);
				if (safe_read_byte(&v1[p * PAGE_SZ], &got) < 0 || got != exp) {
					printf("FAIL [cow_pte_oom_stale_entry]: mode=%d sp=%lu full read failed at page %u\n",
					       mode, sp, p);
					failed = 1;
				}
			}
			if (!failed) {
				if (safe_write_byte(&v1[pg * PAGE_SZ], new_val) < 0 ||
				    v1[pg * PAGE_SZ] != new_val) {
					printf("FAIL [cow_pte_oom_stale_entry]: mode=%d sp=%lu retry write failed\n",
					       mode, sp);
					failed = 1;
				}
			}
			munmap((void *)v1, PMD_SZ);

			volatile uint8_t *v2 = mmap_pmd_aligned(fd2, PMD_SZ, PROT_READ);
			for (unsigned int p = 0; p < PMD_PAGES && !failed; p++) {
				if (v2[p * PAGE_SZ] != expected_byte(p, salt)) {
					printf("FAIL [cow_pte_oom_stale_entry]: mode=%d sp=%lu twin corrupted at page %u\n",
					       mode, sp, p);
					failed = 1;
				}
			}
			munmap((void *)v2, PMD_SZ);
		}

		fsync(fd1);
		close(fd1);
		close(fd2);

		/* The retry write above stores new_val whether or not the OOM hit. */
		struct file_expect ex[2];
		expect_init(&ex[0], "cow_pte_oom_stale_entry", p1, PMD_SZ, salt);
		expect_write(&ex[0], (size_t)pg * PAGE_SZ, 1, new_val);
		expect_init(&ex[1], "cow_pte_oom_stale_entry", p2, PMD_SZ, salt);
		failed = settle_files(failed, mode == 1 && sp == 3, ex, 2);
		}
	}

	if (!failed && oom_hits < 4) {
		printf("FAIL [cow_pte_oom_stale_entry]: expected >=4 OOM hits across modes/spaces, got %ld\n",
		       oom_hits);
		failed = 1;
	}
	printf("[cow_pte_oom_stale_entry] modes=2 spaces=0..3 oom_hits=%ld total_injected=%ld\n",
	       oom_hits, total_injected);
	return case_result("cow_pte_oom_stale_entry", failed);
}

struct delay_writer_ctx {
	volatile uint8_t *vma;
	uint8_t val;
	int spin_iters;
	pthread_barrier_t *bar;
	atomic_int *sigbus;
};

static void *delayed_cow_writer(void *arg)
{
	struct delay_writer_ctx *ctx = arg;
	pthread_barrier_wait(ctx->bar);
	for (volatile int i = 0; i < ctx->spin_iters; i++)
		;
	if (safe_write_byte(ctx->vma, ctx->val) < 0)
		atomic_fetch_add(ctx->sigbus, 1);
	return NULL;
}

/*
 * Reproduces the race between CoW pwrite(2) (which calls
 * invalidate_inode_pages2_range() removing DAX entries before unmapping page
 * tables) and a concurrent MAP_SHARED write fault on an already read-faulted
 * PTE.  If dax_insert_entry() skips unmap_mapping_pages() when the entry is
 * DAX_EMPTY, insert_page_into_pte_locked() hits the stale read-only PTE to
 * the old shared block -> WARN_ON_ONCE(!is_zero_pfn()) + VM_FAULT_SIGBUS.
 */
static int run_cow_write2_invalidate_race_test(const char *dir)
{
	const int rounds = 64;
	const unsigned int span_pages = PMD_PAGES - 1; /* 511 PTEs */
	int failed = 0;
	int total_sigbus = 0;

	for (int r = 0; r < rounds && !failed; r++) {
		char p1[256], p2[256];
		snprintf(p1, sizeof(p1), "%s/invrace_%d_a", dir, r);
		snprintf(p2, sizeof(p2), "%s/invrace_%d_b", dir, r);

		uint8_t salt = (uint8_t)(0x40 + r);
		int fd1 = create_file(p1, PMD_SZ, salt);
		int fd2 = clone_file(p2, fd1);

		/*
		 * Offset PAGE_SZ is not PMD-aligned, so faulting all 511 pages
		 * installs 511 individual read-only PTEs + 511 order-0 XArray
		 * entries.  pwrite() invalidates them one-by-one before calling
		 * unmap_mapping_pages() at the end of the range.
		 */
		volatile uint8_t *vm = mmap(NULL, (size_t)span_pages * PAGE_SZ,
					    PROT_READ | PROT_WRITE, MAP_SHARED,
					    fd1, PAGE_SZ);
		if (vm == MAP_FAILED) {
			perror("mmap invrace");
			exit(1);
		}
		for (unsigned int p = 0; p < span_pages; p++) {
			volatile uint8_t b = vm[p * PAGE_SZ];
			(void)b;
		}

		pthread_barrier_t bar;
		pthread_barrier_init(&bar, NULL, 2);
		atomic_int errors = 0;
		atomic_int sigbus = 0;

		struct pwrite_ctx pw = {
			.fd = fd1,
			.off = PAGE_SZ,
			.len = (size_t)span_pages * PAGE_SZ,
			.val = (uint8_t)(0x91U ^ (uint8_t)r),
			.bar = &bar,
			.errors = &errors,
		};
		/* Vary delay to hit the middle of invalidate_inode_pages2_range() */
		int spin = (r % 8) * 1500;
		struct delay_writer_ctx mw = {
			.vma = &vm[0], /* page 1: first entry removed by pwrite */
			.val = (uint8_t)(0x2dU ^ (uint8_t)r),
			.spin_iters = spin,
			.bar = &bar,
			.sigbus = &sigbus,
		};

		pthread_t tw, tm;
		pthread_create(&tw, NULL, concurrent_pwrite_thread, &pw);
		pthread_create(&tm, NULL, delayed_cow_writer, &mw);
		pthread_join(tw, NULL);
		pthread_join(tm, NULL);
		pthread_barrier_destroy(&bar);

		total_sigbus += atomic_load(&sigbus);
		if (atomic_load(&errors) > 0 || atomic_load(&sigbus) > 0) {
			printf("FAIL [cow_write2_invalidate_race]: round %d spin=%d errors=%d sigbus=%d\n",
			       r, spin, atomic_load(&errors), atomic_load(&sigbus));
			failed = 1;
		}

		munmap((void *)vm, (size_t)span_pages * PAGE_SZ);
		fsync(fd1);

		if (!failed) {
			volatile uint8_t *v2 = mmap_pmd_aligned(fd2, PMD_SZ, PROT_READ);
			for (unsigned int p = 0; p < PMD_PAGES; p++) {
				if (v2[p * PAGE_SZ] != expected_byte(p, salt)) {
					printf("FAIL [cow_write2_invalidate_race]: twin corrupted round %d page %u\n",
					       r, p);
					failed = 1;
					break;
				}
			}
			munmap((void *)v2, PMD_SZ);
		}

		/*
		 * The mmap write races pwrite(2) over the same byte, so either
		 * value may be last; anything else is a lost or torn write.
		 */
		uint8_t raced = 0;
		if (!failed &&
		    (pread(fd1, &raced, 1, pw.off) != 1 ||
		     (raced != pw.val && raced != mw.val))) {
			printf("FAIL [cow_write2_invalidate_race]: round %d raced byte 0x%02x (exp 0x%02x or 0x%02x)\n",
			       r, raced, pw.val, mw.val);
			failed = 1;
		}

		close(fd1);
		close(fd2);

		struct file_expect ex[2];
		expect_init(&ex[0], "cow_write2_invalidate_race", p1, PMD_SZ, salt);
		expect_write(&ex[0], pw.off, pw.len, pw.val);
		expect_write(&ex[0], pw.off, 1, raced);
		expect_init(&ex[1], "cow_write2_invalidate_race", p2, PMD_SZ, salt);
		failed = settle_files(failed, r == rounds - 1, ex, 2);
	}

	printf("[cow_write2_invalidate_race] rounds=%d sigbus=%d\n", rounds, total_sigbus);
	return case_result("cow_write2_invalidate_race", failed);
}

/*
 * Must run with /sys/fs/xfs/debug/always_cow=1: dirty an existing order-0
 * DAX entry via VMA1, then trigger a failed CoW write fault (VM_FAULT_OOM in
 * vmf_insert_page_mkwrite()) via a second VMA2, exercising dax_revert_cow_entry()
 * flushing the pre-existing dirty old_entry before clearing dirty marks.
 */
static int run_cow_pte_oom_dirty_old_entry_test(const char *dir)
{
	if (!have_fail_page_alloc_support()) {
		printf("[cow_pte_oom_dirty_old_entry] SKIP (no fail_page_alloc)\n");
		return 0;
	}

	int failed = 0;
	long oom_hits = 0;
	long total_injected = 0;

	for (unsigned long sp = 0; sp <= 3 && !failed; sp++) {
		char p1[256];
		snprintf(p1, sizeof(p1), "%s/dirtyoom_%lu", dir, sp);

		uint8_t salt = (uint8_t)(0x70 + sp);
		unsigned int pg = 5;
		int fd = create_file(p1, PMD_SZ, salt);

		/* VMA1: dirty order-0 entry (leave unflushed, no fsync) */
		volatile uint8_t *v1 = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
					    MAP_SHARED, fd, (off_t)pg * PAGE_SZ);
		if (v1 == MAP_FAILED) {
			perror("mmap dirtyoom v1");
			exit(1);
		}
		uint8_t val_dirty = (uint8_t)(expected_byte(pg, salt) ^ 0x55U);
		v1[0] = val_dirty;

		/* VMA2 in fresh PMD slot so vmf_insert_page_mkwrite() allocates PTE table */
		size_t reserve = 3 * PMD_SZ;
		void *raw = mmap(NULL, reserve, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (raw == MAP_FAILED) {
			perror("mmap dirtyoom reserve");
			exit(1);
		}
		uintptr_t base = ((uintptr_t)raw + PMD_SZ - 1) & ~(PMD_SZ - 1);
		volatile uint8_t *anchor = mmap((void *)(base + PMD_SZ), PAGE_SZ,
						PROT_READ | PROT_WRITE,
						MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
		if (anchor == MAP_FAILED) {
			perror("mmap dirtyoom anchor");
			exit(1);
		}
		anchor[0] = 0x22;

		volatile uint8_t *vc = mmap((void *)base, PAGE_SZ, PROT_READ | PROT_WRITE,
					    MAP_SHARED | MAP_FIXED, fd, (off_t)pg * PAGE_SZ);
		if (vc == MAP_FAILED) {
			perror("mmap dirtyoom vc");
			exit(1);
		}

		int pfd[2];
		if (pipe(pfd) < 0) {
			perror("pipe dirtyoom");
			exit(1);
		}
		uint8_t val_new = (uint8_t)(val_dirty ^ 0xaaU);
		if (write(pfd[1], &val_new, 1) != 1) {
			perror("pipe write dirtyoom");
			exit(1);
		}

		const long start_times = 10;
		int fault_failed = 0;
		if (configure_fail_page_alloc("10", sp) < 0) {
			printf("FAIL [cow_pte_oom_dirty_old_entry]: configure fail_page_alloc failed\n");
			failed = 1;
		} else {
			set_thread_make_it_fail(1);
			errno = 0;
			ssize_t nr = read(pfd[0], (void *)vc, 1);
			int saved_errno = errno;
			set_thread_make_it_fail(0);

			long rem = read_sysfs_long("/sys/kernel/debug/fail_page_alloc/times");
			long inj = (rem >= 0) ? (start_times - rem) : -1;
			disable_fail_page_alloc();
			total_injected += inj;

			if (nr == -1 && saved_errno == EFAULT && inj >= 1) {
				fault_failed = 1;
				oom_hits++;
			} else if (nr != 1) {
				printf("FAIL [cow_pte_oom_dirty_old_entry]: sp=%lu unexpected nr=%zd errno=%d inj=%ld\n",
				       sp, nr, saved_errno, inj);
				failed = 1;
			}
		}

		close(pfd[0]);
		close(pfd[1]);
		munmap(raw, reserve);

		/* Verify VMA1 read & pread see val_dirty (on OOM) and fsync succeeds */
		if (!failed) {
			uint8_t got = 0;
			uint8_t exp = fault_failed ? val_dirty : val_new;
			if (safe_read_byte(v1, &got) < 0 || got != exp) {
				printf("FAIL [cow_pte_oom_dirty_old_entry]: sp=%lu v1 got=0x%02x exp=0x%02x\n",
				       sp, got, exp);
				failed = 1;
			}
			uint8_t pbuf = 0;
			if (!failed && (pread(fd, &pbuf, 1, (off_t)pg * PAGE_SZ) != 1 || pbuf != exp)) {
				printf("FAIL [cow_pte_oom_dirty_old_entry]: sp=%lu pread got=0x%02x exp=0x%02x\n",
				       sp, pbuf, exp);
				failed = 1;
			}
			if (!failed && fsync(fd) != 0) {
				printf("FAIL [cow_pte_oom_dirty_old_entry]: sp=%lu fsync failed\n", sp);
				failed = 1;
			}
		}

		munmap((void *)v1, PAGE_SZ);
		close(fd);

		/* Which value is current depends on whether the OOM hit. */
		struct file_expect ex;
		expect_init(&ex, "cow_pte_oom_dirty_old_entry", p1, PMD_SZ, salt);
		expect_write(&ex, (size_t)pg * PAGE_SZ, 1,
			     fault_failed ? val_dirty : val_new);
		failed = settle_files(failed, sp == 3, &ex, 1);
	}

	if (!failed && oom_hits < 2) {
		printf("FAIL [cow_pte_oom_dirty_old_entry]: expected >=2 OOM hits, got %ld\n", oom_hits);
		failed = 1;
	}
	printf("[cow_pte_oom_dirty_old_entry] spaces=0..3 oom_hits=%ld total_injected=%ld\n",
	       oom_hits, total_injected);
	return case_result("cow_pte_oom_dirty_old_entry", failed);
}

struct fsync_ctx {
	int fd;
	atomic_int *stop;
	atomic_long *syncs;
};

static void *fsync_racer_thread(void *arg)
{
	struct fsync_ctx *ctx = arg;
	while (!atomic_load(ctx->stop)) {
		fsync(ctx->fd);
		atomic_fetch_add(ctx->syncs, 1);
	}
	return NULL;
}

/*
 * Must be run on an XFS mount with /sys/fs/xfs/debug/always_cow=1 so that a
 * PMD write marks the PMD entry PAGECACHE_TAG_DIRTY|PAGECACHE_TAG_TOWRITE and
 * a subsequent 4K write still sees IOMAP_F_SHARED, exercising the dax_flush()
 * + xas_clear_mark() branch inside dax_downgrade_pmd_entry().
 */
static int run_dirty_pmd_always_cow_test(const char *dir)
{
	int have_fs = have_failslab_support();
	const long start_times = 100000;
	if (have_fs && configure_failslab(1, "100000") < 0) {
		printf("FAIL [dirty_pmd_always_cow]: configure failslab failed\n");
		return 1;
	}

	const unsigned int offsets[] = { 0, 1, 64, 511 };
	int failed = 0;
	long total_syncs = 0;

	for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]) && !failed; i++) {
		for (int with_fsync = 0; with_fsync <= 1 && !failed; with_fsync++) {
			char p1[256];
			unsigned int pg = offsets[i];
			snprintf(p1, sizeof(p1), "%s/dirtypmd_%u_%d", dir, pg, with_fsync);

			uint8_t salt = (uint8_t)(0xd0 + i * 2 + with_fsync);
			int fd = create_file(p1, PMD_SZ, salt);

			volatile uint8_t *v1 = mmap_pmd_aligned(fd, PMD_SZ,
								PROT_READ | PROT_WRITE);
			uint8_t pmd_val = (uint8_t)(expected_byte(0, salt) ^ 0x55U);
			/* Dirty the PMD entry (marks DIRTY + TOWRITE under always_cow) */
			v1[0] = pmd_val;
			long rss = get_vma_rss_kb((void *)v1);
			if (rss < 2048) {
				printf("FAIL [dirty_pmd_always_cow]: pg=%u expected PMD RSS>=2048, got %ld\n",
				       pg, rss);
				failed = 1;
			}

			atomic_int stop = 0;
			atomic_long syncs = 0;
			pthread_t fsync_th;
			struct fsync_ctx fctx = { .fd = fd, .stop = &stop, .syncs = &syncs };
			if (with_fsync) {
				if (pthread_create(&fsync_th, NULL, fsync_racer_thread, &fctx) != 0) {
					perror("pthread_create fsync");
					exit(1);
				}
			}

			volatile uint8_t *vc = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
						    MAP_SHARED, fd, (off_t)pg * PAGE_SZ);
			if (vc == MAP_FAILED) {
				perror("mmap dirty_pmd");
				exit(1);
			}
			uint8_t pte_val = (uint8_t)(expected_byte(pg, salt) ^ 0xaaU);
			if (pte_val == pmd_val)
				pte_val ^= 0x01U;

			if (have_fs)
				set_thread_make_it_fail(1);
			if (safe_write_byte(vc, pte_val) < 0) {
				printf("FAIL [dirty_pmd_always_cow]: SIGBUS pg=%u fsync=%d\n",
				       pg, with_fsync);
				failed = 1;
			}
			if (have_fs)
				set_thread_make_it_fail(0);

			if (with_fsync) {
				atomic_store(&stop, 1);
				pthread_join(fsync_th, NULL);
				total_syncs += atomic_load(&syncs);
			}

			munmap((void *)vc, PAGE_SZ);
			fsync(fd);

			for (unsigned int p = 0; p < PMD_PAGES && !failed; p++) {
				uint8_t exp = expected_byte(p, salt);
				if (p == 0)
					exp = pmd_val;
				if (p == pg)
					exp = pte_val;
				if (v1[p * PAGE_SZ] != exp) {
					printf("FAIL [dirty_pmd_always_cow]: pg=%u fsync=%d page %u got 0x%02x exp 0x%02x\n",
					       pg, with_fsync, p, v1[p * PAGE_SZ], exp);
					failed = 1;
				}
			}

			munmap((void *)v1, PMD_SZ);
			close(fd);

			struct file_expect ex;
			expect_init(&ex, "dirty_pmd_always_cow", p1, PMD_SZ, salt);
			expect_write(&ex, 0, 1, pmd_val);
			expect_write(&ex, (size_t)pg * PAGE_SZ, 1, pte_val);
			failed = settle_files(failed,
					      i == sizeof(offsets) / sizeof(offsets[0]) - 1 &&
					      with_fsync == 1,
					      &ex, 1);
		}
	}

	long injected = 0;
	if (have_fs) {
		long rem = read_sysfs_long("/sys/kernel/debug/failslab/times");
		injected = (rem >= 0) ? (start_times - rem) : -1;
		disable_failslab();
		if (injected <= 0) {
			/*
			 * These files are not reflinked, so only always_cow
			 * makes the 4K write a CoW that splits the PMD entry.
			 * XFS latches always_cow at mount time.
			 */
			printf("FAIL [dirty_pmd_always_cow]: failslab injected=%ld (expected >0); was %s mounted after setting /sys/fs/xfs/debug/always_cow=1?\n",
			       injected, dir);
			failed = 1;
		}
	}

	printf("[dirty_pmd_always_cow] cases=8 fsyncs=%ld failslab=%s injected=%ld\n",
	       total_syncs, have_fs ? "on" : "off", injected);
	return case_result("dirty_pmd_always_cow", failed);
}

int main(int argc, char **argv)
{
	const char *dir = "/mnt";
	int dir_given = 0;
	int run_both_mapped = 0;
	int only_dirty_pmd = 0;
	int only_both_mapped = 0;
	int only_invrace = 0;
	int check_kept = 0;
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--both-mapped") == 0)
			run_both_mapped = 1;
		else if (strcmp(argv[i], "--dirty-pmd") == 0)
			only_dirty_pmd = 1;
		else if (strcmp(argv[i], "--only-both-mapped") == 0)
			only_both_mapped = 1;
		else if (strcmp(argv[i], "--only-invrace") == 0)
			only_invrace = 1;
		else if (strcmp(argv[i], "--keep") == 0)
			g_keep = 1;
		else if (strcmp(argv[i], "--check-kept") == 0)
			check_kept = 1;
		else if (strncmp(argv[i], "--", 2) == 0) {
			fprintf(stderr, "usage: %s [--both-mapped|--dirty-pmd|--only-both-mapped|--only-invrace] [--keep] [DIR]\n"
				"       %s --check-kept [DIR] < KEEP-lines\n",
				argv[0], argv[0]);
			return 2;
		} else {
			dir = argv[i];
			dir_given = 1;
		}
	}
	if (check_kept)
		return run_check_kept(dir_given ? dir : NULL);

	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sigbus_handler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = SA_NODEFER;
	sigaction(SIGBUS, &sa, NULL);

	int failures = 0;
	if (only_dirty_pmd) {
		failures += run_dirty_pmd_always_cow_test(dir);
		failures += run_cow_pte_oom_dirty_old_entry_test(dir);
	} else if (only_both_mapped) {
		failures += run_cow_in_pmd_test("cow_pmd_both_mapped", dir, 0, 1);
	} else if (only_invrace) {
		failures += run_cow_write2_invalidate_race_test(dir);
	} else {
		failures += run_cow_in_pmd_test("cow_pmd_off0", dir, 0, 0);
		failures += run_cow_in_pmd_test("cow_pmd_mid", dir, 1, 0);
		failures += run_cow_in_pmd_test("cow_pmd_end", dir, PMD_PAGES - 1, 0);
		failures += run_cow_pmd_multi_writes_test(dir);
		failures += run_cow_pmd_concurrent_test(dir);
		failures += run_cow_pmd_failslab_writers_test(dir);
		failures += run_cow_pmd_pmd_contender_test(dir);
		failures += run_cow_pmd_pinned_test("cow_pmd_pinned_downgrade", dir, 0);
		failures += run_cow_pmd_pinned_test("cow_pmd_full_pinned", dir, 1);
		failures += run_cow_pmd_twin_pinned_race_test(dir);
		failures += run_cow_pte_pinned_replace_test(dir);
		failures += run_cow_pmd_pinned_killable_test(dir);
		failures += run_cow_pmd_pinned_uaccess_signal_test(dir);
		failures += run_cow_pmd_concurrent_write2_test(dir);
		failures += run_cow_pmd_edge_offsets_and_hi_pmd_test(dir);
		failures += run_cow_pmd_fatal_oom_rollback_test(dir);
		failures += run_cow_pte_oom_stale_entry_test(dir);
		failures += run_shared_read_pingpong_test(dir);
		failures += run_non_cow_write_in_pmd_test(dir);
		if (run_both_mapped)
			failures += run_cow_in_pmd_test("cow_pmd_both_mapped", dir, 0, 1);
	}

	printf("=== SUMMARY: %d failures (sigbus_count=%d) ===\n",
	       failures, atomic_load(&g_any_sigbus));
	return failures ? 1 : 0;
}
