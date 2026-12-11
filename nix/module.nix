self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.shelly-cert-push;
  toml = pkgs.formats.toml { };
  # Files the unit may read via LoadCredential; paths in `settings` can refer to
  # them as $CREDENTIALS_DIRECTORY/<name>.
  credentials =
    lib.optional (cfg.httpreqPasswordFile != null) "httpreq-password:${cfg.httpreqPasswordFile}"
    ++ lib.mapAttrsToList (n: p: "${n}:${p}") cfg.extraCredentials;
  settings = lib.recursiveUpdate {
    acme.account_dir = "$STATE_DIRECTORY";
  } cfg.settings;
  configFile = toml.generate "shelly-cert-push.toml" settings;
in
{
  options.services.shelly-cert-push = {
    enable = lib.mkEnableOption "renewal of ACME certificates on Shelly Gen2+ devices";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "shelly-cert-push flake package";
      description = "The shelly-cert-push package to use.";
    };

    settings = lib.mkOption {
      type = toml.type;
      default = { };
      description = ''
        Contents of the configuration file (TOML). See the README for all keys:
        `acme.*`, `renew.*`, `metrics.textfile_path` and a `device` list.
      '';
    };

    httpreqPasswordFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        File with the password for the httpreq/dns01proxy endpoint. Passed to
        the service with `LoadCredential`; never copied into the Nix store.
      '';
    };

    extraCredentials = lib.mkOption {
      type = lib.types.attrsOf lib.types.path;
      default = { };
      example = {
        device-one = "/run/secrets/shelly-one";
      };
      description = ''
        Further secret files (for example device passwords) made available as
        `$CREDENTIALS_DIRECTORY/<name>`; reference them from `settings`
        with `password_file = "$CREDENTIALS_DIRECTORY/<name>"`.
      '';
    };

    interval = lib.mkOption {
      type = lib.types.str;
      default = "daily";
      description = "systemd calendar expression for the renewal check.";
    };

    metricsDirectory = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Directory of a node-exporter textfile collector. When set, the service
        may write there; point `settings.metrics.textfile_path` into it.
      '';
    };

    supplementaryGroups = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Extra groups for the service, for example to write the metrics directory.";
    };
  };

  config = lib.mkIf cfg.enable {
    systemd.services.shelly-cert-push = {
      description = "Renew certificates on Shelly devices";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${lib.getExe cfg.package} renew -config ${configFile}";
        DynamicUser = true;
        StateDirectory = "shelly-cert-push";
        LoadCredential = credentials;
        SupplementaryGroups = cfg.supplementaryGroups;
        ReadWritePaths = lib.optional (cfg.metricsDirectory != null) cfg.metricsDirectory;
        # Hardening
        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
        ];
        RestrictNamespaces = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        CapabilityBoundingSet = "";
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@privileged"
          "~@resources"
        ];
        ProtectClock = true;
        ProtectHostname = true;
        ProtectProc = "invisible";
        ProcSubset = "pid";
        RestrictSUIDSGID = true;
        RemoveIPC = true;
        UMask = "0077";
      };
    };

    systemd.timers.shelly-cert-push = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = cfg.interval;
        RandomizedDelaySec = "1h";
        Persistent = true;
      };
    };
  };
}
