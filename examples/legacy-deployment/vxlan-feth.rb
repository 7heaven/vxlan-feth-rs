class VxlanFeth < Formula
  desc "Userspace VXLAN over macOS feth, with a Tailscale-aware example gateway service"
  homepage "https://github.com/realityone/vxlan-feth-rs"
  url "file:///opt/homebrew/Library/Taps/example/homebrew-local/dist/vxlan-feth-0.1.0-ipv6-automatic1-arm64.tar.gz"
  version "0.1.0"
  sha256 "f02f092d0db365b466703f1e7de20b37bc79814ef79944a35af9a3dcb5b1dc53"
  revision 4

  depends_on :macos
  depends_on arch: :arm64

  def install
    bin.install "vxlan-feth"
    libexec.install "vxlan-feth-service"
    pkgshare.install "source"
    (etc/"vxlan-feth").install "example.yaml"
    (var/"log/vxlan-feth").mkpath
    (var/"run/vxlan-feth").mkpath
  end

  service do
    run [opt_libexec/"vxlan-feth-service", etc/"vxlan-feth/example.yaml", opt_bin/"vxlan-feth"]
    require_root true
    keep_alive true
    throttle_interval 10
    stop_timeout 15
    log_path var/"log/vxlan-feth/service.log"
    error_log_path var/"log/vxlan-feth/error.log"
    environment_variables RUST_LOG: "info", NO_COLOR: "1"
  end

  def caveats
    <<~EOS
      Local Apple Silicon build based on a84b2a4 with UDP batching, network recovery and IPv6 autoconfiguration.
      Source snapshot: #{pkgshare}/source
      Configuration: #{etc}/vxlan-feth/example.yaml
      This example gateway instance uses feth100/feth101, DHCP, VNI 100 and 192.0.2.1:4789.
      It monitors network changes and stalled LAN connectivity, rebuilding automatically.
      Manage with: sudo brew services start|stop|restart vxlan-feth
      Inspect: vxlan-feth inspect -s #{var}/run/vxlan-feth/inspect.sock stats
    EOS
  end

  test do
    assert_match "Userspace VXLAN", shell_output("#{bin}/vxlan-feth --help")
  end
end
