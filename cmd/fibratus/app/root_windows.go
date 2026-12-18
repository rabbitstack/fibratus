//go:build windows

/*
 * Copyright 2026 by Nedim Sabic Sabic
 * Copyright 2026 by Mostafa Moradian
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

package app

import (
	"github.com/rabbitstack/fibratus/cmd/fibratus/app/capture"
	"github.com/rabbitstack/fibratus/cmd/fibratus/app/config"
	"github.com/rabbitstack/fibratus/cmd/fibratus/app/list"
	"github.com/rabbitstack/fibratus/cmd/fibratus/app/replay"
	"github.com/rabbitstack/fibratus/cmd/fibratus/app/rules"
	"github.com/rabbitstack/fibratus/cmd/fibratus/app/run"
	"github.com/rabbitstack/fibratus/cmd/fibratus/app/service"
	"github.com/rabbitstack/fibratus/cmd/fibratus/app/stats"
	"github.com/rabbitstack/fibratus/cmd/fibratus/app/systray"
)

func registerCommands() {
	RootCmd.AddCommand(capture.Command, replay.Command, service.Command, stats.Command, config.Command, list.Command, rules.Command, systray.Command, run.Command, sensorCmd, docsCmd, versionCmd)
}
