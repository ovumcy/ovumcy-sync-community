package services

import (
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// enrollmentTOTPStep is the step a test enrolls with against the real clock:
// the previous one, which the verifier still accepts, so the current step's
// code stays free for the "next" code a later call sends. It waits out the
// last two seconds of a step, so a step rollover between computing the step
// and the service reading its clock cannot push it out of the window.
func enrollmentTOTPStep() int64 {
	for {
		now := time.Now().UTC().Unix()
		if now%security.TOTPStepSeconds < security.TOTPStepSeconds-2 {
			return now/security.TOTPStepSeconds - 1
		}
		time.Sleep(250 * time.Millisecond)
	}
}
