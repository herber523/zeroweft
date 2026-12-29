class Zeroweft < Formula
  desc "Post-quantum zero-server L3 VPN"
  homepage "https://github.com/herber523/zeroweft"
  version "0.3.2"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/herber523/zeroweft/releases/download/v#{version}/zw-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "69b76296cbc7a3f25123dfad488ae0778e511d33702bc33fdd1844ae58c23854"
    else
      url "https://github.com/herber523/zeroweft/releases/download/v#{version}/zw-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_SHA256_DARWIN_X64"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/herber523/zeroweft/releases/download/v#{version}/zw-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_SHA256_LINUX_ARM64"
    else
      url "https://github.com/herber523/zeroweft/releases/download/v#{version}/zw-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "31f3ce40bff0e876307d6dc799d4286c9563e952dc61346d0be37a06d4db7e30"
    end
  end

  def install
    bin.install "zw"
  end

  test do
    assert_match "zeroweft", shell_output("#{bin}/zw --help")
  end
end
