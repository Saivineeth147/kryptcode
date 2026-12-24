class Kryptcode < Formula
  desc "Secrets and permissions gateway for AI coding agents"
  homepage "https://kryptcode.com"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/Saivineeth147/kryptcode/releases/download/v0.5.0/kryptcode_0.5.0_darwin_arm64.tar.gz"
      sha256 "686ece401e5396046f390d5200b69167d3850bcb8fc10b2e1e20b7dcc411a0fa"
    end
    on_intel do
      url "https://github.com/Saivineeth147/kryptcode/releases/download/v0.5.0/kryptcode_0.5.0_darwin_amd64.tar.gz"
      sha256 "5f837bac6a8a9c84222ee5720171188315f760e2ce1c5ca2313b6097cd381dea"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Saivineeth147/kryptcode/releases/download/v0.5.0/kryptcode_0.5.0_linux_arm64.tar.gz"
      sha256 "1d6090d724965c6dc7c65ce6dfbb5d0a982880e9595b741b8ab65dd1888e45fd"
    end
    on_intel do
      url "https://github.com/Saivineeth147/kryptcode/releases/download/v0.5.0/kryptcode_0.5.0_linux_amd64.tar.gz"
      sha256 "3c165d01ceadccf7d21e3f568a6de217eb49cf3fc325bef946ae98a1535bae54"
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
