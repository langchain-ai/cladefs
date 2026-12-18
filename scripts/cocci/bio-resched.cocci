// Mutants: bio-no-resched
// A DAX segment copy can wait for a host mapping without scheduling in the
// guest. On PREEMPT_NONE even a progressing bio can starve the watchdog.
// Board 18551. Check the successful path through the loop, including short bios.
@exists@
iterator bio_for_each_segment;
expression E;
@@
bio_for_each_segment(...) {
  ...
* E = vext_disk_copy(...);
  ... when != cond_resched()
}
