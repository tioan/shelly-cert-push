# VM test for the NixOS module: the service must start under its sandbox,
# read its credentials, find a still-valid certificate on a fake device and
# write metrics; the timer must be scheduled.
{ self, pkgs }:
pkgs.testers.runNixOSTest {
  name = "shelly-cert-push-module";
  nodes.machine =
    { pkgs, ... }:
    {
      imports = [ self.nixosModules.default ];
      environment.systemPackages = [ pkgs.openssl ];
      environment.etc."httpreq-password".text = "not-a-real-password\n";
      services.shelly-cert-push = {
        enable = true;
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        httpreqPasswordFile = "/etc/httpreq-password";
        settings = {
          acme = {
            email = "test@example.test";
            endpoint = "https://dns.example.test/";
            username = "acct";
          };
          metrics.textfile_path = "$STATE_DIRECTORY/metrics.prom";
          device = [
            {
              name = "fake";
              address = "127.0.0.1";
              hostnames = [ "fake.example.test" ];
            }
          ];
        };
      };
      systemd.services.fake-shelly = {
        wantedBy = [ "multi-user.target" ];
        before = [ "shelly-cert-push.service" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 ${./fake-shelly.py} /etc/fake.crt /etc/fake.key";
      };
    };

  testScript = ''
    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed(
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 90 "
        "-subj /CN=fake.example.test -keyout /etc/fake.key -out /etc/fake.crt"
    )
    machine.systemctl("restart fake-shelly.service")
    machine.wait_for_open_port(443)

    # Valid certificate on the device: the run must succeed without touching the CA.
    machine.succeed("systemctl start shelly-cert-push.service")
    out = machine.succeed("journalctl -u shelly-cert-push.service --no-pager")
    assert "nothing to do" in out, out
    machine.succeed("grep -q 'shelly_cert_push_last_run_success{device=\"fake\"} 1' /var/lib/private/shelly-cert-push/metrics.prom")

    # The timer is scheduled and the unit is reasonably sandboxed.
    machine.succeed("systemctl list-timers --no-pager | grep -q shelly-cert-push")
    score = machine.succeed("systemd-analyze security shelly-cert-push.service --no-pager | tail -1")
    print(score)
    assert "UNSAFE" not in score and "EXPOSED" not in score, score
  '';
}
