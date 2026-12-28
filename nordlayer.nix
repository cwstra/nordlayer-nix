# NordLayer VPN — opt-in (off unless a host sets services.nordlayer.enable).
#
# NordLayer isn't in nixpkgs. It's a proprietary .deb whose daemon assumes a normal Debian
# filesystem — it forks helpers from /usr/libexec/nordlayer/ and runs /sbin/ip, paths NixOS
# doesn't have. So we repackage the .deb and run the daemon inside an FHS chroot: a sandbox
# that gives it a Debian-shaped /usr while /etc, /var, /run come from the real host.
#
# It's the same daemon as consumer NordVPN (libtelio core — https://github.com/NordSecurity/
# libtelio), so this mirrors how the community packages nordvpn.
#
# The full list of NixOS-vs-NordLayer problems and why each fix exists is in
# README. Update: re-fetch the .deb, bump version + hash
# (`nix store prefetch-file <url>`), then `nordlayer login`.
{ config, lib, pkgs, ... }:
let
  cfg = config.services.nordlayer;

  version = "3.5.0";

  # The .deb, unpacked and ELF-patched. The deb's usr/ becomes $out (bin/, sbin/, libexec/,
  # share/), its etc/ is kept under $out/etc. The chroot mounts $out as /usr; the CLI runs
  # straight off $out/bin on the host.
  nordlayerBase = pkgs.stdenv.mkDerivation {
    pname = "nordlayer-unwrapped";
    inherit version;

    src = pkgs.fetchurl {
      # `latest` is a moving target; the pinned hash is what keeps the build reproducible.
      url = "https://downloads.nordlayer.com/linux/latest/debian/latest/nordlayer_latest_amd64.deb";
      hash = "sha256-Z9Cwfi+/+jo4E62/VlkGMoW09dZCdExEma3KGWNSoGI=";
    };

    nativeBuildInputs = [ pkgs.dpkg pkgs.autoPatchelfHook ];
    buildInputs = [ pkgs.stdenv.cc.cc.lib pkgs.libcap_ng pkgs.libxml2 pkgs.libidn2 pkgs.zlib ];

    unpackPhase = "dpkg-deb -x $src .";
    sourceRoot = ".";
    dontConfigure = true;
    dontBuild = true;

    installPhase = ''
      runHook preInstall
      mkdir -p $out
      mv usr/* $out/
      mv etc $out/

      # Browser SSO returns its token via this deeplink. Point it at the capability wrapper
      # (`click` needs CAP_IPC_LOCK too) and drop Terminal — it's a headless handoff.
      substituteInPlace $out/share/applications/nordlayer-deeplink.desktop \
        --replace-fail 'Exec=nordlayer click %u' 'Exec=/run/wrappers/bin/nordlayer click %u' \
        --replace-fail 'Terminal=true' 'Terminal=false'
      runHook postInstall
    '';

    meta.description = "NordLayer VPN client, unwrapped (repackaged from the official .deb)";
  };

  # The daemon, wrapped in an FHS chroot. targetPkgs are the tools it shells out to, mounted
  # under the chroot's /usr; /etc, /var, /run are the host's, so its DNS helper writes the
  # real /etc/resolv.conf. runScript resolves to /usr/sbin/nordlayerd on the chroot PATH.
  nordlayerd = pkgs.buildFHSEnv {
    name = "nordlayerd";
    runScript = "nordlayerd";
    targetPkgs = pkgs: [
      nordlayerBase
      pkgs.iproute2     # /sbin/ip — routing
      pkgs.iptables     # firewall rules the daemon installs
      pkgs.procps
      pkgs.sysctl
      pkgs.openvpn      # the OpenVPN protocol fallback
      pkgs.wireguard-tools
      pkgs.cacert
      pkgs.libxml2
      pkgs.libidn2
      pkgs.zlib
      pkgs.libcap_ng
      pkgs.fd
    ];
    # buildFHSEnv links bin/sbin/lib/share into /usr but NOT /libexec, and the daemon forks
    # its DNS + OpenVPN helpers from /usr/libexec/nordlayer/. Recreate that dir by hand.
    extraBuildCommands = ''
      mkdir -p usr/libexec
      ln -s ${nordlayerBase}/libexec/nordlayer usr/libexec/nordlayer
    '';
  };
in
{
  options.services.nordlayer = {
    enable = lib.mkEnableOption "NordLayer VPN client (then authenticate with `nordlayer login`)";

    killSwitch = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Enforce NordLayer's kill switch. It's a runtime daemon setting with no config-file
        knob, so it's applied via the CLI on each start. Off lets `nordlayer disconnect`
        restore normal internet without a reboot; on blocks all non-tunnel traffic whenever
        the VPN isn't carrying traffic.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ nordlayerBase ];   # nordlayer CLI + diagtool on PATH

    # The CLI won't start without CAP_IPC_LOCK — it reads its own /proc/self/status and
    # exits 77 if the cap is missing (it mlocks key material). A read-only store binary can't
    # carry file-caps, so a wrapper grants it.
    security.wrappers.nordlayer = {
      source = "${nordlayerBase}/bin/nordlayer";
      owner = "root";
      group = "nordlayer";
      permissions = "u+rx,g+rx";
      capabilities = "cap_ipc_lock+eip";   # /run/wrappers/bin precedes the profile on PATH
    };

    # Gates the daemon socket and the CLI wrapper. The host adds its interactive user to it.
    users.groups.nordlayer = { };

    # Without this the tunnel connects then dies: strict reverse-path filtering drops the
    # WireGuard return packets arriving on the tunnel interface. Standard for wg VPNs.
    networking.firewall.checkReversePath = false;

    # Config + trust store the daemon reads at /etc/nordlayer (the chroot sees host /etc).
    # From the package so the repo carries no opaque copy.
    environment.etc."nordlayer/config.hcl".source = "${nordlayerBase}/etc/nordlayer/config.hcl";
    environment.etc."nordlayer/cacerts/cyberhop.pem".source = "${nordlayerBase}/etc/nordlayer/cacerts/cyberhop.pem";

    # Register the deeplink so the browser SSO callback resolves instead of "no apps
    # available".
    xdg.mime.defaultApplications."x-scheme-handler/nordlayer" = "nordlayer-deeplink.desktop";

    # The daemon runs as root inside the chroot — how these clients expect to run, and what
    # lets its forked helpers set DNS and routes with no setcap dance. Group=nordlayer so the
    # socket it opens under /run/nordlayer is reachable by the CLI.
    systemd.services.nordlayer = {
      description = "NordLayer secure network access";
      documentation = [ "https://nordlayer.com/" ];
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        # The real daemon runs inside the chroot, not as the unit's MainPID, so a restart can
        # orphan it. Reap any stray before starting (the leading `-` ignores "no match").
        ExecStartPre = "-${pkgs.procps}/bin/pkill -x nordlayerd";
        ExecStart = "${nordlayerd}/bin/nordlayerd -config /etc/nordlayer/config.hcl";
        # The daemon opens its socket 0600 root. The .deb gets group perms from systemd
        # socket-activation, which can't survive the chroot's clone() (sd_listen_fds sees a
        # mismatched LISTEN_PID and bails). So reopen it to the group once it appears — that's
        # what lets the CLI reach the daemon without sudo.
        ExecStartPost = pkgs.writeShellScript "nordlayer-post-start" ''
          sock=/run/nordlayer/nordlayer.sock
          for _ in $(seq 1 50); do [ -S "$sock" ] && break; sleep 0.2; done
          if [ -S "$sock" ]; then
            ${pkgs.coreutils}/bin/chgrp nordlayer "$sock"
            ${pkgs.coreutils}/bin/chmod 0660 "$sock"
          fi
          # Kill switch is a runtime setting, so enforce the declared state here. Retry: the
          # daemon may not take commands the instant the socket appears, and it's a no-op
          # before `nordlayer login`.
          for _ in $(seq 1 15); do
            /run/wrappers/bin/nordlayer settings set killswitch ${if cfg.killSwitch then "on" else "off"} --silent >/dev/null 2>&1 && break
            sleep 0.4
          done
        '';
        Group = "nordlayer";
        RuntimeDirectory = "nordlayer";     # /run/nordlayer (socket lives here)
        RuntimeDirectoryMode = "0750";
        StateDirectory = "nordlayer";        # /var/lib/nordlayer (db + auth state)
        StateDirectoryMode = "0700";
        Restart = "on-failure";
        RestartSec = 5;
      };
    };

    # NordLayer's disconnect restores its own DNS backup, which can be an empty file —
    # leaving the system with no nameservers (routing tears down cleanly; DNS doesn't).
    # Watch /etc/resolv.conf and refill it from NetworkManager whenever it's left empty.
    systemd.paths.nordlayer-dns-guard = {
      wantedBy = [ "multi-user.target" ];
      pathConfig.PathChanged = "/etc/resolv.conf";
    };
    systemd.services.nordlayer-dns-guard = {
      serviceConfig.Type = "oneshot";
      path = [ pkgs.networkmanager pkgs.gnugrep pkgs.gnused ];
      script = ''
        grep -q '^nameserver' /etc/resolv.conf 2>/dev/null && exit 0   # already populated
        nmcli general reload dns-full 2>/dev/null || true              # let NM rewrite it
        grep -q '^nameserver' /etc/resolv.conf 2>/dev/null && exit 0
        # fallback: rebuild from the active connection's DNS
        nmcli -t -f IP4.DNS device show 2>/dev/null \
          | sed -nE 's/.*:(.+)$/nameserver \1/p' | sort -u > /run/nordlayer-dns.tmp
        [ -s /run/nordlayer-dns.tmp ] && cat /run/nordlayer-dns.tmp > /etc/resolv.conf
        rm -f /run/nordlayer-dns.tmp
      '';
    };
  };
}
