class Arniko < Formula
  desc "Security scanner for AI-era stacks"
  homepage "https://dirgha.ai/arniko"
  url "https://github.com/Dirgha-AI/arniko/releases/download/v0.3.1/dirgha-arniko-0.3.1.tgz"
  # Built from the 0.3.1 release commit. Regenerate it from the tagged asset
  # with `./scripts/package.sh pins <asset>`.
  sha256 "3c56d1e9b06733efcedd32ec8772032c4240e01f20c74c542c68a14dcbfcdd9a"
  license any_of: ["Apache-2.0", "MPL-2.0"]

  depends_on "node"

  def install
    system "npm", "install", *std_npm_args
    bin.install_symlink libexec.glob("bin/*")
    generate_completions_from_executable(bin/"arniko", "completion", shells: [:bash, :zsh, :fish])
  end

  def caveats
    <<~EOS
      Arniko installs no scanner binaries. It detects the ones you have and
      reports each absent one as skipped, with the reason, so a run never claims
      a clean result for a tool that did not run.
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/arniko --version")

    # A planted credential, so the test fails if the install produced a CLI that
    # starts and finds nothing.
    #
    # The expected status is 1: `arniko scan` exits 1 when the result carries a
    # critical finding. Homebrew's shell_output asserts the status it is given, so
    # the default of 0 would fail this test on a correct install.
    (testpath/"leak.js").write('export const token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789AB";' + "\n")
    output = shell_output("#{bin}/arniko scan --target #{testpath} --tools arniko-secrets --format json", 1)
    assert_match "leak.js", output
    assert_match "critical", output
  end
end
