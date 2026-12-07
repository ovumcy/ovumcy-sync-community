package services

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
)

// seedGenerationAboveTheBound stores a blob at generation the way v0.3.0
// could (a device clock a day ahead), past the current ceiling.
func seedGenerationAboveTheBound(t *testing.T, sync *SyncService, accountID, sessionHash string, input PutBlobInput, generation int64) {
	t.Helper()
	outlier := models.EncryptedBlob{
		AccountID:      accountID,
		SchemaVersion:  1,
		Generation:     generation,
		ChecksumSHA256: input.ChecksumSHA256,
		Ciphertext:     input.Ciphertext,
		CiphertextSize: len(input.Ciphertext),
		UpdatedAt:      sync.now(),
	}
	if _, err := sync.store.UpsertEncryptedBlob(context.Background(), sessionHash, generation, outlier); err != nil {
		t.Fatalf("seed pre-upgrade generation: %v", err)
	}
}

func storedBlobGeneration(t *testing.T, sync *SyncService, accountID string) int64 {
	t.Helper()
	blob, err := sync.GetBlob(context.Background(), accountID)
	if err != nil {
		t.Fatalf("get blob: %v", err)
	}
	return blob.Generation
}

// A client whose anti-rollback floor sits on a pre-upgrade generation sends
// floor + 1 with expected = floor; that exact successor is written although
// it is above the ceiling.
func TestPutBlobAdvancesAGenerationStoredAboveTheBoundByOne(t *testing.T) {
	sync, accountID, sessionHash, input := newBlobGenerationFixture(t)
	base := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	sync.now = func() time.Time { return base }

	stored := base.Add(24 * time.Hour).UnixMilli()
	seedGenerationAboveTheBound(t, sync, accountID, sessionHash, input, stored)

	input.Generation = stored + 1
	input.ExpectedGeneration = &stored
	if _, err := sync.PutBlob(context.Background(), accountID, sessionHash, input); err != nil {
		t.Fatalf("exact successor over a stored generation above the bound: %v", err)
	}
	if got := storedBlobGeneration(t, sync, accountID); got != stored+1 {
		t.Fatalf("stored generation = %d, want %d", got, stored+1)
	}
}

// Above the ceiling nothing but the exact successor of a stored generation
// that is itself above it is written, so no write can park a row there that
// was not already there.
func TestPutBlobAboveTheBoundRefusesAnythingButTheExactSuccessor(t *testing.T) {
	sync, accountID, sessionHash, input := newBlobGenerationFixture(t)
	base := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	sync.now = func() time.Time { return base }
	ceiling := maxAcceptableBlobGeneration(base)

	stored := base.Add(24 * time.Hour).UnixMilli()
	seedGenerationAboveTheBound(t, sync, accountID, sessionHash, input, stored)

	ptr := func(v int64) *int64 { return &v }
	cases := []struct {
		name       string
		generation int64
		expected   *int64
		want       error
	}{
		{"no expected generation", stored + 1, nil, ErrInvalidBlob},
		{"skips ahead", stored + 2, ptr(stored), ErrInvalidBlob},
		{"expected 0", stored + 1, ptr(0), ErrInvalidBlob},
		{"stale expected", stored, ptr(stored - 1), ErrStaleGeneration},
	}
	for _, tc := range cases {
		input.Generation = tc.generation
		input.ExpectedGeneration = tc.expected
		if _, err := sync.PutBlob(context.Background(), accountID, sessionHash, input); !errors.Is(err, tc.want) {
			t.Fatalf("%s: want %v, got %v", tc.name, tc.want, err)
		}
		if got := storedBlobGeneration(t, sync, accountID); got != stored {
			t.Fatalf("%s: refused write moved the generation to %d", tc.name, got)
		}
	}

	// A row within the bound is never advanced past it, even as successor.
	input.Generation = ceiling
	input.ExpectedGeneration = &stored
	if _, err := sync.PutBlob(context.Background(), accountID, sessionHash, input); err != nil {
		t.Fatalf("write at the ceiling over the outlier: %v", err)
	}
	input.Generation = ceiling + 1
	input.ExpectedGeneration = ptr(ceiling)
	if _, err := sync.PutBlob(context.Background(), accountID, sessionHash, input); !errors.Is(err, ErrInvalidBlob) {
		t.Fatalf("successor above the bound of a row within it: want ErrInvalidBlob, got %v", err)
	}
	if got := storedBlobGeneration(t, sync, accountID); got != ceiling {
		t.Fatalf("stored generation = %d, want %d", got, ceiling)
	}
}

// Writers that all saw an empty account and send expected generation 0:
// exactly one lands, every other gets ErrStaleGeneration, whatever its
// generation.
func TestPutBlobExpectedZeroCreatesExactlyOnce(t *testing.T) {
	syncService, accountID, sessionHash, input := newBlobGenerationFixture(t)
	base := time.Now().UTC()
	zero := int64(0)

	const writers = 8
	var wg sync.WaitGroup
	results := make(chan error, writers)
	for i := 0; i < writers; i++ {
		write := input
		write.Generation = base.UnixMilli() - int64(i)
		write.ExpectedGeneration = &zero
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := syncService.PutBlob(context.Background(), accountID, sessionHash, write)
			results <- err
		}()
	}
	wg.Wait()
	close(results)

	won := 0
	for err := range results {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, ErrStaleGeneration):
			t.Fatalf("losing first write: want ErrStaleGeneration, got %v", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d first writes landed, want exactly 1", won)
	}

	negative := int64(-1)
	input.Generation = base.UnixMilli() + 1
	input.ExpectedGeneration = &negative
	if _, err := syncService.PutBlob(context.Background(), accountID, sessionHash, input); !errors.Is(err, ErrInvalidBlob) {
		t.Fatalf("negative expected generation: want ErrInvalidBlob, got %v", err)
	}
}
