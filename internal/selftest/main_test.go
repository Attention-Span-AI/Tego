// SPDX-License-Identifier: AGPL-3.0-only

package selftest

import (
	"os"
	"testing"

	"github.com/attention-span-ai/tego/internal/testutil"
)

func TestMain(m *testing.M) { os.Exit(testutil.GuardedMain(m)) }
