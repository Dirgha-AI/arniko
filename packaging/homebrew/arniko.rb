class Arniko < Formula
  desc "Security scanner for AI-era stacks"
  homepage "https://dirgha.ai/arniko"
  url "https://github.com/Dirgha-AI/arniko/releases/download/v0.2.4/dirgha-arniko-0.2.4.tgz"
  # The 0.2.4 tarball is not published yet, so this hash is the sha256 of the
  # asset built on dirgha-server with `./scripts/package.sh tgz`, written here
  # by `./scripts/package.sh pins <asset>`. Re-pin it from the published asset
  # with `./scripts/package.sh pins <asset>` when that exists.
  sha256 "35fc8849539cbe508202a0c0f0c3c5c3930c80de6b2c3dfb429f3e56c191aac5"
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
