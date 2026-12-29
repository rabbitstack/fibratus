# Copyright 2019-2026 by Nedim Sabic Sabic
# https://www.fibratus.io
# All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#  http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# NixOS module. Import it and set services.fibratus.enable.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.fibratus;
  yaml = pkgs.formats.yaml { };
  configFile = yaml.generate "fibratus.yml" cfg.settings;
in
{
  options.services.fibratus = {
    enable = lib.mkEnableOption "the Fibratus security sensor";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./package.nix { }";
      description = ''
        The Fibratus package to use. Override its `version` with the one of the release,
        or else it reports itself as a development build.
      '';
    };

    settings = lib.mkOption {
      type = yaml.type;
      default = { };
      example = lib.literalExpression ''
        {
          rules.rule-paths = [ "''${./rules}/*.yml" ];
          eventsource.enable-dns = false;
        }
      '';
      description = ''
        The content of {file}`/etc/fibratus/fibratus.yml`. It ends up in the Nix store,
        which every user can read, so don't put secrets here. Rule paths are added to
        those of the shipped rules. Use `lib.mkForce` to replace them.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    services.fibratus.settings = {
      rules = {
        rule-paths = [ "${cfg.package}/etc/fibratus/rules/*.yml" ];
        macro-paths = [ "${cfg.package}/etc/fibratus/rules/macros/*.yml" ];
      };
      logging.log-stdout = lib.mkDefault true;
    };

    environment.systemPackages = [ cfg.package ];
    environment.etc."fibratus/fibratus.yml".source = configFile;

    # Reuses the shipped unit, so the hardening isn't repeated here.
    systemd.packages = [ cfg.package ];
    systemd.services.fibratus = {
      wantedBy = [ "multi-user.target" ];
      restartTriggers = [ configFile ];
    };
  };
}
