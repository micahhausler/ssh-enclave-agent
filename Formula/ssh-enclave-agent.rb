class SshEnclaveAgent < Formula
  desc "SSH agent for non-exportable keys in the Mac's Secure Enclave"
  homepage "https://github.com/micahhausler/ssh-enclave-agent"
  url "https://github.com/micahhausler/ssh-enclave-agent/releases/download/v0.1.0/ssh-enclave-agent-0.1.0.tar.gz"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  license "Apache-2.0"
  head "https://github.com/micahhausler/ssh-enclave-agent.git", branch: "main"

  depends_on xcode: ["26.0", :build]
  depends_on macos: :sonoma

  def install
    # Homebrew's clang shim fails under SwiftPM 6.4.4.
    ENV.delete("CC")
    system "swift", "build", "--disable-sandbox", "-c", "release"
    bin.install ".build/release/ssh-enclave-agent", "contrib/enclave-ssh-keygen"
    pkgshare.install "contrib/com.micahhausler.ssh-enclave-agent.plist"
  end

  test do
    assert_equal "ssh-enclave-agent #{version}", shell_output("#{bin}/ssh-enclave-agent --version").strip
  end
end
