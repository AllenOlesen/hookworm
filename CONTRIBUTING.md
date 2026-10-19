# Contributing to hookworm

## AI-assisted contributions

AI-assisted code is fine, but you should stand behind and be familiar with
what you're submitting. Whatever tools you used, the contribution is yours:

- **Understand every change.** You should be able to explain what your code
  does and why, and answer review questions about it without going back to the
  tool that wrote it. This matters especially here, where a subtle mistake in
  page-protection or instruction-relocation code can corrupt a running process
  instead of failing cleanly.
- **Verify it yourself.** Build it and run the tests
  (`cargo test -- --test-threads=1`) before opening a PR. Don't submit code you
  haven't run, or tests you haven't watched fail and then pass.
- **Commit under your own name.** Commits must be authored by you, with your
  own name and email. Don't add `Co-Authored-By` trailers, session links,
  "Generated with …" lines, or other attribution for AI tools to commit
  messages or PR descriptions. The commit history records who is responsible
  for each change, and that's you.
