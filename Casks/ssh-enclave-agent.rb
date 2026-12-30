# frozen_string_literal: true

cask "ssh-enclave-agent" do
  version "0.1.1"
  sha256 "4c204a91da693fb2ff3a236ff9fab03ea4815eccbabdc99c7057a32e97c9047e"

  url "https://github.com/micahhausler/ssh-enclave-agent/releases/download/v#{version}/ssh-enclave-agent-#{version}-darwin-arm64.tar.gz"
  name "ssh-enclave-agent"
  desc "SSH agent for non-exportable keys in the Secure Enclave"
  homepage "https://github.com/micahhausler/ssh-enclave-agent"

  depends_on arch: :arm64
  depends_on macos: :sonoma

  binary "ssh-enclave-agent"
  binary "enclave-ssh-keygen"
  artifact "dev.hausler.ssh-enclave-agent.plist",
           target: "#{HOMEBREW_PREFIX}/share/ssh-enclave-agent/dev.hausler.ssh-enclave-agent.plist"
end
