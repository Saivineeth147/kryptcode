class Kryptcode < Formula
  desc "Secrets and permissions gateway for AI coding agents"
  homepage "https://kryptcode.com"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/Saivineeth147/kryptcode/releases/download/v0.5.1/kryptcode_0.5.1_darwin_arm64.tar.gz"
      sha256 "047cbb571c2ef5c0064fede892865c5b63fedf2e567b9617396bb9022246253d"
    end
    on_intel do
      url "https://github.com/Saivineeth147/kryptcode/releases/download/v0.5.1/kryptcode_0.5.1_darwin_amd64.tar.gz"
      sha256 "928595623946923f0c56bb6c1ead8b4327b3c8b785f6e80467653f2ea2cf5dd6"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Saivineeth147/kryptcode/releases/download/v0.5.1/kryptcode_0.5.1_linux_arm64.tar.gz"
      sha256 "f821e350f50ff641b73f2248c753d14b8d25883888846e3cb8fcc140948470bc"
    end
    on_intel do
      url "https://github.com/Saivineeth147/kryptcode/releases/download/v0.5.1/kryptcode_0.5.1_linux_amd64.tar.gz"
      sha256 "8936948ac0ac4ffe6b8a60010157be8e0798796a101c90dce126a3aec0080ef4"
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
