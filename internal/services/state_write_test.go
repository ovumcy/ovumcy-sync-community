package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry/registrytest"
)

func genesisInput(ledger *registrytest.Ledger, device registrytest.Party) StateWriteInput {
	recoveryPackage := ledger.Deliver(device, registry.Recovery)
	blob := rekeyBlobInput(string(ledger.Envelope(device, 1)), 1)
	blob.SchemaVersion = 6
	return StateWriteInput{
		Operation: StateAppend, Entries: ledger.Entries, Deliveries: ledger.DeliverAll(device),
		RecoveryPackage: &recoveryPackage, Blob: &blob, ExpectedGeneration: expectGeneration(0),
		ExpectedChecksum: ExpectedChecksum{Sent: true},
	}
}

// A registry that arrives between a request's reads and its write stops the
// protocol 1 re-key in the transaction.
func TestRekeyOfAListedAccountNeedsProtocolTwo(t *testing.T) {
	syncService, registered := newRekeyFixture(t)
	ctx := context.Background()
	device := registrytest.NewDevice()
	ledger := registrytest.NewLedger(registrytest.NewPhrase(), device)
	if _, _, err := syncService.WriteState(ctx, models.Account{ID: registered.AccountID}, ownerStepUp(registered), genesisInput(ledger, device)); err != nil {
		t.Fatalf("write state: %v", err)
	}
	for _, keep := range []bool{false, true} {
		_, _, err := syncService.Rekey(ctx, registered.AccountID, ownerStepUp(registered), RekeyInput{
			RecoveryKey: rekeyedPackageInput(), Blob: rekeyBlobInput("v1", time.Now().UnixMilli()),
			ExpectedGeneration: expectGeneration(1), KeepStoredPackage: keep,
		})
		if !errors.Is(err, ErrProtocol2Required) {
			t.Fatalf("keep %v: got %v", keep, err)
		}
	}
}

// The chain is read after the head; one that ends elsewhere by then is another
// write's, not a fault of the request.
func TestChainReadAfterAnotherWriteIsAConflict(t *testing.T) {
	syncService, registered := newRekeyFixture(t)
	ctx := context.Background()
	stale := db.StateWrite{AccountID: registered.AccountID, ExpectedRegistryHashHex: "0000"}
	if _, err := syncService.chainToExtend(ctx, stale); !errors.Is(err, db.ErrRegistryConflict) {
		t.Fatalf("got %v", err)
	}
	if err := syncService.store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := syncService.chainToExtend(ctx, stale); err == nil || errors.Is(err, db.ErrRegistryConflict) {
		t.Fatalf("a closed store gave %v", err)
	}
}

// What the request read before its transaction may be out of date by then: its
// session is gone, or a mint without permissions closed the managed account's
// state writes.
func TestStateWriteOvertakenByARevokeOrAMintStoresNothing(t *testing.T) {
	syncService, registered := newRekeyFixture(t)
	ctx := context.Background()
	device := registrytest.NewDevice()
	ledger := registrytest.NewLedger(registrytest.NewPhrase(), device)
	for _, tc := range []struct {
		account models.Account
		stepUp  StepUp
		want    error
	}{
		{models.Account{ID: registered.AccountID}, StepUp{SessionTokenHash: "gone"}, ErrUnauthorized},
		{models.Account{ID: registered.AccountID, Mode: "managed", BridgeStateWrites: true}, ownerStepUp(registered), ErrManagedStepUp},
	} {
		if _, _, err := syncService.WriteState(ctx, tc.account, tc.stepUp, genesisInput(ledger, device)); !errors.Is(err, tc.want) {
			t.Fatalf("got %v, want %v", err, tc.want)
		}
		if listed, err := syncService.store.HasRegistry(ctx, registered.AccountID); err != nil || listed {
			t.Fatalf("registry stored = %v, %v", listed, err)
		}
	}
}
