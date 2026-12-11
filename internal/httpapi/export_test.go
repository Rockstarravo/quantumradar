package httpapi

import "time"

// SetSecurityTxtNow replaces the security.txt clock until restore runs.
func SetSecurityTxtNow(now func() time.Time) (restore func()) {
	old := securityTxtNow
	securityTxtNow = now
	return func() { securityTxtNow = old }
}
