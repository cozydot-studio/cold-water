# Cold Water

Cold Water is a second opinion before you install or trust something you found online. Give Claude an AI skill, a GitHub repo, a prompt, or an article. It reads the source without running anything in it, and gives you one of three verdicts: skip it, keep one piece, or worth trying.

Cold Water is for adults aged 18 and over.

## What it looks for

- **Hidden risks:** invisible text, hidden comments, commands that download and run code, and requests for your keys or passwords.
- **Sales funnels:** posts and tools whose real purpose is to sell a course, a community, or a subscription.
- **Empty hype:** prompts that only tell the AI to think harder, with no working method.
- **Proof and overlap:** whether the author shows real results, and whether Claude already does this.

You can also ask it to find the three biggest weaknesses in your own idea or draft, with the smallest fix for each.

## Example prompts

1. `Check this skill before I install it:` with the folder or file
2. `Is this worth reading?` followed by a link
3. `先潑冷水，這個 prompt 值得留嗎？` followed by the prompt
4. `Cold water check my own draft:` followed by your text

## What it stores and sends

Cold Water is one skill made of written instructions. It contains no scripts, hooks, or servers.

- **Commands:** when Claude can run commands, the skill asks it to take a first look with its own read-only commands, such as listing files and counting suspicious patterns.
- **Files:** to look inside a `.zip` or `.skill` file, Claude may unpack it into a new empty folder on your computer or in its workspace. Delete that folder when you are done.
- **Links:** if you give Claude a link, it opens that page with its own web tools.
- **Sends:** nothing goes to CozyDot Studio. There is no account, analytics, or advertising. Claude processes what you share under Anthropic's terms.

[Privacy Policy](https://github.com/cozydot-studio/cold-water/blob/main/claude-plugin/PRIVACY.md)

## Limits

This is a first filter, not an antivirus or a sandbox. A clean result does not prove that something is safe, and hidden instructions in a web page can reach Claude before they are spotted. For work or high-risk systems, also use a dedicated security scanner.

## Support

Questions, bugs, and security reports: hello@cozydot.app

## License

MIT. See [LICENSE](LICENSE).
