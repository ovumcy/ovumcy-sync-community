package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// A password that only the hashing refuses is an input error, and any other
// failure of it is not.
func TestRegisterAnswersARefusedHash(t *testing.T) {
	broken := errors.New("broken")
	for _, test := range []struct{ fails, want error }{
		{security.ErrWeakPassword, ErrInvalidRegistrationInput},
		{broken, broken},
	} {
		service := NewAuthService(openTestStore(t), time.Hour)
		service.hashPassword = func(string) (string, error) { return "", test.fails }
		if _, err := service.Register(context.Background(), "owner@example.com", "correct horse battery staple"); !errors.Is(err, test.want) {
			t.Errorf("%v: got %v, want %v", test.fails, err, test.want)
		}
	}
}
