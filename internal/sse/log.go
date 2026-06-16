// Package sse provides small helpers for formatting log lines that are pushed
// onto SSE log channels by the recon orchestrators.
package sse

import "fmt"

// Info emits a "[*] ..." line.
func Info(ch chan<- string, format string, args ...interface{}) {
	ch <- fmt.Sprintf("[*] "+format, args...)
}

// OK emits a "[+] ..." line.
func OK(ch chan<- string, format string, args ...interface{}) {
	ch <- fmt.Sprintf("[+] "+format, args...)
}

// Warn emits a "[!] ..." line.
func Warn(ch chan<- string, format string, args ...interface{}) {
	ch <- fmt.Sprintf("[!] "+format, args...)
}

// Fail emits a "[-] ..." line.
func Fail(ch chan<- string, format string, args ...interface{}) {
	ch <- fmt.Sprintf("[-] "+format, args...)
}

// Banner emits a multi-line phase banner.
func Banner(ch chan<- string, title string) {
	line := "###############################################################"
	ch <- ""
	ch <- line
	ch <- "# " + title
	ch <- line
}
