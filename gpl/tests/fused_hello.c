// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
// Copyright 2026 The cladefs Authors.

/*
 * The smallest fused guest (AGENTS.md: unkernel guests are fused Wasm64): a program linked into
 * the unkernel kernel. It checks what fusing must get right: its constructor ran, after the
 * kernel came up (it makes a system call); musl's symbols (memcmp, open, ...) don't collide with
 * the kernel's; its system calls reach Linux (a file written and read back on the kernel's
 * tmpfs); and, given the CPU count as its argument, that its threads run on more than one CPU at
 * once (the host's thread per CPU), meeting at a barrier none passes until all are there. (Not by
 * the CPUs online its affinity says: the unikernel pins its first task to CPU 0.) Past the
 * barrier, all at once, the threads map and unmap memory and malloc and free it: what the kernel
 * hands one thread (its private-mapping arena, its brk) must come zeroed and stay that thread's,
 * which each checks by marking it and finding its mark again. A second argument limits the churn
 * to mappings ("map") or allocations ("heap"). Should the threads not be done in WATCHDOG_S, a
 * watchdog says where each is (its state, its round) and fails the run. Last, the work the
 * kernel defers to a system call's return runs: a file whose last descriptor dup2 replaces gives
 * its blocks back (its last fput()).
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#define THREADS 8
#define ROUNDS 500
#define KEPT 16
#define WATCHDOG_S 20

static int ctor_pid;
static pthread_barrier_t all_running;
static int cpu_of[THREADS];
static int churn_failed[THREADS];
static int churn_round[THREADS];
static int churn_done;
static int churn_maps = 1, churn_heap = 1;

__attribute__((constructor)) static void before_main(void)
{
	ctor_pid = getpid();
}

static int holds(const unsigned char *p, size_t n, unsigned char v)
{
	for (size_t i = 0; i < n; i++)
		if (p[i] != v)
			return 0;
	return 1;
}

/*
 * Thread id's memory churn: KEPT mappings and KEPT allocations held at a time, each replaced every
 * KEPT rounds. 0, or the step that failed: 1 a mapping lost its mark, 2 a new one failed or was not
 * zeroed, 3 an allocation lost its mark, 4 malloc failed.
 */
static int churn(int id)
{
	unsigned char mark = (unsigned char)(0x40 + id);
	unsigned char *map[KEPT] = {0}, *heap[KEPT] = {0};
	size_t map_len[KEPT] = {0}, heap_len[KEPT] = {0};
	unsigned seed = 2654435761u * (unsigned)(id + 1);

	for (int r = 0; r < ROUNDS + KEPT; r++) {
		int k = r % KEPT;

		if (map[k]) {
			if (!holds(map[k], map_len[k], mark))
				return 1;
			munmap(map[k], map_len[k]);
			map[k] = NULL;
		}
		if (heap[k]) {
			if (!holds(heap[k], heap_len[k], mark))
				return 3;
			free(heap[k]);
			heap[k] = NULL;
		}
		if (r >= ROUNDS)
			continue;
		__atomic_store_n(&churn_round[id], r, __ATOMIC_RELAXED);
		seed = seed * 1103515245u + 12345u;
		if (churn_maps) {
			map_len[k] = 4096u * (1 + (seed >> 16) % 8);
			map[k] = mmap(NULL, map_len[k], PROT_READ | PROT_WRITE,
			              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (map[k] == MAP_FAILED || !holds(map[k], map_len[k], 0)) {
				map[k] = NULL;
				return 2;
			}
			memset(map[k], mark, map_len[k]);
		}
		if (churn_heap) {
			heap_len[k] = 16 + (seed >> 8) % 20000;
			heap[k] = malloc(heap_len[k]);
			if (!heap[k])
				return 4;
			memset(heap[k], mark, heap_len[k]);
		}
	}
	return 0;
}

static void *worker(void *arg)
{
	int i = (int)(long)arg;

	cpu_of[i] = sched_getcpu();
	pthread_barrier_wait(&all_running);
	churn_failed[i] = churn(i);
	__atomic_fetch_add(&churn_done, 1, __ATOMIC_SEQ_CST);
	return NULL;
}

/* Each task's state (/proc/self/task/N/stat's third field) and each worker's churn round. */
static void *watchdog(void *arg)
{
	(void)arg;
	for (int s = 0; s < WATCHDOG_S; s++) {
		sleep(1);
		if (__atomic_load_n(&churn_done, __ATOMIC_SEQ_CST) == THREADS)
			return NULL;
	}
	printf("FUSED-HELLO-FAIL churn not done in %d s; rounds:", WATCHDOG_S);
	for (int i = 0; i < THREADS; i++)
		printf(" %d", __atomic_load_n(&churn_round[i], __ATOMIC_RELAXED));
	printf("\n");
	(void)mount("proc", "/proc", "proc", 0, NULL);
	DIR *d = opendir("/proc/self/task");
	for (struct dirent *e; d && (e = readdir(d));) {
		char path[64], line[512] = {0};
		if (e->d_name[0] == '.')
			continue;
		snprintf(path, sizeof(path), "/proc/self/task/%s/stat", e->d_name);
		FILE *f = fopen(path, "r");
		if (f && fgets(line, sizeof(line), f))
			printf("  task %s", line);
		if (f)
			fclose(f);
		snprintf(path, sizeof(path), "/proc/self/task/%s/wchan", e->d_name);
		f = fopen(path, "r");
		if (f && fgets(line, sizeof(line), f))
			printf("    wchan %s\n", line);
		if (f)
			fclose(f);
	}
	if (d)
		closedir(d);
	fflush(stdout);
	int fd = open("/proc/sysrq-trigger", O_WRONLY);
	if (fd >= 0) {
		(void)write(fd, "t", 1);
		close(fd);
	}
	_exit(1);
}

/* The distinct CPUs THREADS threads ran on, or -1 if one failed (its churn said why). */
static int threads_cpus(void)
{
	pthread_t t[THREADS];
	int seen[64] = {0};
	int distinct = 0;

	pthread_t dog;

	pthread_barrier_init(&all_running, NULL, THREADS);
	if (pthread_create(&dog, NULL, watchdog, NULL) != 0 || pthread_detach(dog) != 0)
		return -1;
	for (long i = 0; i < THREADS; i++)
		if (pthread_create(&t[i], NULL, worker, (void *)i) != 0)
			return -1;
	for (int i = 0; i < THREADS; i++)
		pthread_join(t[i], NULL);
	for (int i = 0; i < THREADS; i++) {
		if (cpu_of[i] < 0 || cpu_of[i] >= 64)
			return -1;
		if (!seen[cpu_of[i]]++)
			distinct++;
	}
	for (int i = 0; i < THREADS; i++) {
		if (churn_failed[i]) {
			printf("FUSED-HELLO-FAIL thread %d's memory churn failed at step %d\n", i,
			       churn_failed[i]);
			return -1;
		}
	}
	return distinct;
}

/*
 * Whether a file whose last descriptor dup2(2) replaces gives its blocks on the kernel's tmpfs back,
 * which happens in its last fput(): the kernel defers that to the task's work, which runs as the
 * dup2 returns. 0 if it does, or the blocks still held.
 */
static long dup2_releases(void)
{
	static char block[1 << 20];
	struct statvfs before, after;
	int fd, null;

	memset(block, 0x5a, sizeof(block));
	if (statvfs("/tmp", &before) != 0)
		return -1;
	fd = open("/tmp/released", O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0 || write(fd, block, sizeof(block)) != (ssize_t)sizeof(block) ||
	    unlink("/tmp/released") != 0)
		return -1;
	null = open("/dev/null", O_RDONLY);
	if (null < 0 || dup2(null, fd) != fd)
		return -1;
	close(null);
	close(fd);
	if (statvfs("/tmp", &after) != 0)
		return -1;
	return after.f_bfree >= before.f_bfree ? 0 : (long)(before.f_bfree - after.f_bfree);
}

__attribute__((noinline)) static void diag_trigger_trap(void)
{
	__builtin_trap();
}

__attribute__((noinline)) static void diag_trigger_hang(void)
{
	volatile unsigned long spin = 0;
	for (;;)
		spin++;
}

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "--trap") == 0)
		diag_trigger_trap();
	if (argc > 1 && strcmp(argv[1], "--hang") == 0)
		diag_trigger_hang();
	static const char msg[] = "written through the fused kernel";
	char back[sizeof(msg)] = {0};
	int cpus = argc > 1 ? atoi(argv[1]) : 1;
	if (argc > 2) {
		churn_maps = strcmp(argv[2], "heap") != 0;
		churn_heap = strcmp(argv[2], "map") != 0;
	}
	int fd, ran_on;

	if (ctor_pid <= 0) {
		printf("FUSED-HELLO-FAIL constructor did not run under the kernel (pid %d)\n", ctor_pid);
		return 1;
	}
	fd = open("/tmp/fused", O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0 || write(fd, msg, sizeof(msg)) != (ssize_t)sizeof(msg) ||
	    pread(fd, back, sizeof(back), 0) != (ssize_t)sizeof(back) || memcmp(msg, back, sizeof(msg)) != 0) {
		printf("FUSED-HELLO-FAIL file round trip\n");
		return 1;
	}
	close(fd);
	ran_on = threads_cpus();
	if (ran_on < 0 || (cpus > 1 && ran_on < 2)) {
		printf("FUSED-HELLO-FAIL %d threads ran on %d of %d CPUs\n", THREADS, ran_on, cpus);
		return 1;
	}
	long held = dup2_releases();
	if (held != 0) {
		printf("FUSED-HELLO-FAIL a file dup2 closed kept %ld blocks (its last fput never ran)\n", held);
		return 1;
	}
	printf("FUSED-HELLO-OK pid %d, %d threads on %d of %d CPUs\n", getpid(), THREADS, ran_on, cpus);
	fflush(stdout);
	return 0;
}
