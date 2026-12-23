/*
 * Copyright 2019-present by Nedim Sabic Sabic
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

package ps

import (
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"golang.org/x/sys/windows"
)

const (
	// userCacheTTL is the time to live of the successfully resolved accounts.
	// Accounts can be renamed, so we don't want to cache them forever.
	userCacheTTL = time.Minute * 45
	// userRetryPeriod is the time after which the failed lookup is repeated. The
	// lookup of the domain account fails when the domain controller is unreachable.
	userRetryPeriod = time.Minute
	// userResolutionCacheSize is the maximum number of entries kept in the cache.
	userResolutionCacheSize = 128
)

var (
	users     *UserResolver
	usersOnce sync.Once
)

// Users returns the process-wide user resolver. It is shared by the
// snapshotter and the decoders, so they benefit from the same cache.
func Users() *UserResolver {
	usersOnce.Do(func() { users = NewUserResolver() })
	return users
}

// UserResolver converts security identifiers to their associated account names.
// The OS account lookup is expensive, since it may involve RPC calls to the
// local security authority or domain controllers, and the same handful of SIDs
// repeat for virtually all processes. The resolver memoizes the results, and
// it is safe for concurrent use.
type UserResolver struct {
	usersCache *expirable.LRU[string, account]
	lookup     func(sid string) (string, error)
}

// account is the outcome of the lookup.
type account struct {
	name string
	// retryAt is the time the failed lookup is repeated. It is zero if the
	// account is resolved.
	retryAt time.Time
}

// NewUserResolver creates a new user resolver.
func NewUserResolver() *UserResolver {
	return &UserResolver{
		usersCache: expirable.NewLRU[string, account](userResolutionCacheSize, nil, userCacheTTL),
		lookup:     lookupAccount,
	}
}

// GetUser returns the domain\\user for the given SID in string format. Empty
// strings are returned if the SID is empty or can't be resolved. The failed
// lookups are cached too, but only for a short time.
func (r *UserResolver) GetUser(ownerSidString string) string {
	if acc, ok := r.usersCache.Get(ownerSidString); ok {
		if acc.retryAt.IsZero() || time.Now().Before(acc.retryAt) {
			return acc.name
		}
	}
	name, err := r.lookup(ownerSidString)
	if err != nil {
		r.usersCache.Add(ownerSidString, account{retryAt: time.Now().Add(userRetryPeriod)})
		return ""
	}
	r.usersCache.Add(ownerSidString, account{name: name})
	return name
}

// lookupAccount asks the OS for the account that owns the SID.
func lookupAccount(s string) (string, error) {
	sid, err := windows.StringToSid(s)
	if err != nil {
		return "", err
	}
	user, domain, _, err := sid.LookupAccount("")
	if err != nil {
		return "", err
	}
	return domain + "\\" + user, nil
}

// Len returns the number of entries in the cache.
func (r *UserResolver) Len() int {
	return r.usersCache.Len()
}

func splitDomainUser(s string) (string, string) {
	if parts := strings.Split(s, `\`); len(parts) == 2 {
		return parts[0], parts[1]
	}
	return "", ""
}
