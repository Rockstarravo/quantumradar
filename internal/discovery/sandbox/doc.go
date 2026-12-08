// Package sandbox restricts dedicated detector parser processes with a
// seccomp filter, so a hostile input is decoded with only the system calls
// a parser needs.
package sandbox
