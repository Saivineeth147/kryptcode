class Kryptcode < Formula
  desc "Secrets and permissions gateway for AI coding agents"
  homepage "https://kryptcode.com"
  version "0.4.1"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/Saivineeth147/kryptcode/releases/download/v0.4.1/kryptcode_0.4.1_darwin_arm64.tar.gz"
      sha256 "6a7fae3d08851c4424e6304ae2501acf802b2f49121c65aa89e589e8481fdf2f"
    end
    on_intel do
      url "https://github.com/Saivineeth147/kryptcode/releases/download/v0.4.1/kryptcode_0.4.1_darwin_amd64.tar.gz"
      sha256 "1f25f5e777d82171c56409fcde742411b24ad6c6883fcd655ddc122204c55e87"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Saivineeth147/kryptcode/releases/download/v0.4.1/kryptcode_0.4.1_linux_arm64.tar.gz"
      sha256 "b7dcc8d3f01b39a8d3e1c4ecf6a4464ab1a1fa9ee8349e3d0b0bb42980f1c1d6"
    end
    on_intel do
      url "https://github.com/Saivineeth147/kryptcode/releases/download/v0.4.1/kryptcode_0.4.1_linux_amd64.tar.gz"
      sha256 "cb5024ff784ad6d9937d52f2c4cd3cf11005819fc4b311b3b2787ac585566a47"
    end
  end

  def install
    bin.install "kryptcode"
    generate_completions_from_executable(bin/"kryptcode", "completion")
  end

  def caveats
    <<~EOS
      To set it up:
        kryptcode init
      Then follow https://kryptcode.com/docs/quickstart
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/kryptcode version")
    system bin/"kryptcode", "init", "--config", testpath/"kryptcode.yaml"
    assert_path_exists testpath/"ca.pem"
  end
end
