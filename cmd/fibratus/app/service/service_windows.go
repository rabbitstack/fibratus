/*
 * Copyright 2019-2020 by Nedim Sabic Sabic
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

package service

import "github.com/spf13/cobra"

// Command groups the service management commands. Starting, stopping and
// removing the service is left to the service control manager and the installer.
var Command = &cobra.Command{
	Use:   "service",
	Short: "Install fibratus service and check its status",
}

func init() {
	Command.AddCommand(installCommand)
	Command.AddCommand(statusCommand)
}
