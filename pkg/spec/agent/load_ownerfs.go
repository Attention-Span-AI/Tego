// SPDX-License-Identifier: AGPL-3.0-only

package agent

import "github.com/attention-span-ai/tego/pkg/spec/config"

// ErrOwnerUnreliable is a rules file on a file system whose owner and permissions tego cannot rely on (ADR 0059):
// config.ReadRulesFile, the one function every rules file is read through, refuses it.
var ErrOwnerUnreliable = config.ErrOwnerUnreliable
