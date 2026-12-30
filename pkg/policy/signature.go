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

import "crypto/sha256"

// SignatureID is the unique identifier of the signature. It consists of the
// namespace and the source.
type SignatureID string

// SignatureKind tells what a signature contains and who consumes it.
type SignatureKind string

// YARASignature is a file with YARA rules.
const YARASignature SignatureKind = "yara"

// SignatureDef is a signature artifact in the form its author wrote it. Only
// the consumer of its kind interprets the content.
type SignatureDef struct {
	// ID is unique across all policies.
	ID SignatureID

	// Kind tells what the content is.
	Kind SignatureKind

	// Namespace separates signatures that may use the same names.
	Namespace string

	// Source is the file path, or the config option of inline signatures.
	Source string

	// Content is shared between the policies and must not be modified.
	Content []byte

	// Digest is the hash of the content.
	Digest [sha256.Size]byte
}

// NewSignatureDef creates the signature definition with the given content.
func NewSignatureDef(kind SignatureKind, namespace, source string, content []byte) *SignatureDef {
	return &SignatureDef{
		ID:        SignatureID(namespace + ":" + source),
		Kind:      kind,
		Namespace: namespace,
		Source:    source,
		Content:   content,
		Digest:    sha256.Sum256(content),
	}
}
