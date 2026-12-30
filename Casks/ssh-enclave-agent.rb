# frozen_string_literal: true

cask "ssh-enclave-agent" do
  version "0.1.0"
  sha256 "6fbc157cd551c7f10f732d6e4fda46d1eefa5dbcd8ac65b2e1936acf74cd9b4f"

  url "https://github.com/micahhausler/ssh-enclave-agent/releases/download/v#{version}/ssh-enclave-agent-#{version}-darwin-arm64.tar.gz"
  name "ssh-enclave-agent"
  desc "SSH agent for non-exportable keys in the Secure Enclave"
  homepage "https://github.com/micahhausler/ssh-enclave-agent"

  depends_on arch: :arm64
  depends_on macos: :sonoma

  binary "ssh-enclave-agent"
  binary "enclave-ssh-keygen"
  artifact "com.micahhausler.ssh-enclave-agent.plist",
           target: "#{HOMEBREW_PREFIX}/share/ssh-enclave-agent/com.micahhausler.ssh-enclave-agent.plist"
end
