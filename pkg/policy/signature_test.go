/*
 * Copyright 2026 by Nedim Sabic Sabic
 * https://www.fibratus.io
 * All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package policy

import (
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNewSignatureDef(t *testing.T) {
	sig := NewSignatureDef(YARASignature, "apt", "a.yar", []byte("rule a { condition: true }"))
	assert.Equal(t, SignatureID("apt:a.yar"), sig.ID)
	assert.Equal(t, YARASignature, sig.Kind)
	assert.Equal(t, "apt", sig.Namespace)
	assert.Equal(t, "a.yar", sig.Source)
	assert.Equal(t, sha256.Sum256([]byte("rule a { condition: true }")), sig.Digest)

	// the same file can be used in two namespaces
	other := NewSignatureDef(YARASignature, "crimeware", "a.yar", sig.Content)
	assert.NotEqual(t, sig.ID, other.ID)
	assert.Equal(t, sig.Digest, other.Digest)
}
