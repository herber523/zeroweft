class Zeroweft < Formula
  desc "Post-quantum zero-server L3 VPN"
  homepage "https://github.com/herber523/zeroweft"
  version "0.3.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/herber523/zeroweft/releases/download/v#{version}/zw-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_DARWIN_ARM64"
    else
      url "https://github.com/herber523/zeroweft/releases/download/v#{version}/zw-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_DARWIN_X64"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/herber523/zeroweft/releases/download/v#{version}/zw-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_LINUX_ARM64"
    else
      url "https://github.com/herber523/zeroweft/releases/download/v#{version}/zw-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_LINUX_X64"
    end
  end

  def install
    bin.install "zw"
  end

  test do
    assert_match "zeroweft", shell_output("#{bin}/zw --help")
  end
end
