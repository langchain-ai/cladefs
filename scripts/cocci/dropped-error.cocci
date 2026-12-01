// The result of a function returning int, the guest's error convention, called as a statement and
// dropped. A call meant to drop its result says so with a cast to void.

@defined@
identifier f;
@@
int f(...) { ... }

@declared@
identifier f;
parameter list ps;
@@
int f(ps);

@@
identifier defined.f;
expression list es;
@@
* f(es);

@@
identifier declared.f;
expression list es;
@@
* f(es);
