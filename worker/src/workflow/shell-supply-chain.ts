type Command = {
  words: string[];
  after: string;
  downloadSubstitution: boolean;
};
type Parsed = { commands: Command[]; nested: Parsed[]; complete: boolean };

// A small lexical shell profile, not a shell evaluator. Operators inside quoted
// words are data; substitutions are separately parsed as executable syntax.
function shellCommands(source: string, depth = 0): Parsed {
  const result: Parsed = { commands: [], nested: [], complete: depth < 8 };
  if (!result.complete || source.length > 65536) {
    result.complete = false;
    return result;
  }
  let words: string[] = [],
    word = "",
    started = false,
    quote = "";
  let downloadSubstitution = false;
  const flushWord = () => {
    if (started) words.push(word);
    word = "";
    started = false;
  };
  const flush = (after: string) => {
    flushWord();
    if (words.length)
      result.commands.push({ words, after, downloadSubstitution });
    words = [];
    downloadSubstitution = false;
  };
  for (let i = 0; i < source.length; i++) {
    if (result.commands.length + words.length > 512) {
      result.complete = false;
      break;
    }
    const ch = source[i]!;
    if (ch === "\\" && quote !== "'") {
      const next = source[++i];
      if (next === undefined) result.complete = false;
      else if (next !== "\n") {
        word += next;
        started = true;
      }
      continue;
    }
    if (quote === "'") {
      if (ch === "'") quote = "";
      else word += ch;
      continue;
    }
    if ((ch === "$" || (ch === "<" && !quote)) && source[i + 1] === "(") {
      let end = i + 2,
        nesting = 1,
        innerQuote = "";
      for (; end < source.length; end++) {
        const c = source[end]!;
        if (c === "\\" && innerQuote !== "'") {
          end++;
          continue;
        }
        if (innerQuote) {
          if (c === innerQuote) innerQuote = "";
          continue;
        }
        if (c === "'" || c === '"') innerQuote = c;
        else if (c === "(") nesting++;
        else if (c === ")" && --nesting === 0) break;
      }
      const nested = shellCommands(source.slice(i + 2, end), depth + 1);
      result.nested.push(nested);
      result.complete &&= end < source.length && nested.complete;
      downloadSubstitution ||= nested.commands.some(isDownload);
      word += "$(...)";
      started = true;
      i = end;
      continue;
    }
    if (ch === "`") {
      let end = i + 1;
      for (; end < source.length; end++) {
        if (source[end] === "\\") end++;
        else if (source[end] === "`") break;
      }
      const nested = shellCommands(source.slice(i + 1, end), depth + 1);
      result.nested.push(nested);
      result.complete &&= end < source.length && nested.complete;
      downloadSubstitution ||= nested.commands.some(isDownload);
      word += "$(...)";
      started = true;
      i = end;
      continue;
    }
    if (quote === '"') {
      if (ch === '"') quote = "";
      else word += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      started = true;
      continue;
    }
    if (ch === "#" && !started) {
      while (i < source.length && source[i] !== "\n") i++;
      flush("\n");
      continue;
    }
    if (ch === ";" || ch === "|" || ch === "&" || ch === "\n") {
      const doubled = (ch === "|" || ch === "&") && source[i + 1] === ch;
      flush(doubled ? ch + source[++i] : ch);
      continue;
    }
    if (/\s/.test(ch)) {
      flushWord();
      continue;
    }
    // These forms require shell grammar beyond this lexical profile. They can
    // never establish integrity or a successfully applied commit pin.
    if (/[`<>]/.test(ch)) result.complete = false;
    word += ch;
    started = true;
  }
  if (quote) result.complete = false;
  flush("");
  for (const command of result.commands)
    if (
      isInterpreter(command) &&
      command.words[1] === "-c" &&
      command.words.length === 3
    )
      result.nested.push(shellCommands(command.words[2]!, depth + 1));
  return result;
}

const executable = (command: Command): string => {
  const words = [...command.words];
  while (["sudo", "env"].includes(words[0] ?? "")) words.shift();
  while (/^[A-Za-z_][A-Za-z0-9_]*=/.test(words[0] ?? "")) words.shift();
  return (words[0] ?? "").split("/").at(-1)!;
};
const isDownload = (command: Command): boolean =>
  ["curl", "wget", "fetch"].includes(executable(command));
const isInterpreter = (command: Command): boolean =>
  [
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "python",
    "python3",
    "perl",
    "node",
    "ruby",
    "eval",
  ].includes(executable(command));
const remoteClone = (command: Command): boolean =>
  command.words[0] === "git" &&
  command.words[1] === "clone" &&
  command.words.some((word) =>
    /^(?:https?:\/\/|git:\/\/|ssh:\/\/|git@)/i.test(word),
  );
const build = (command: Command): boolean =>
  /^(?:make|cmake|ninja|meson|\.\/configure)$/.test(command.words[0] ?? "") ||
  /^(?:cargo (?:build|install)|pip3? install|npm (?:install|ci|run build)|pnpm (?:install|build)|yarn (?:install|build)|go (?:build|install)|python3? setup\.py)\b/.test(
    command.words.join(" "),
  );

function pinnedBuild(parsed: Parsed): boolean {
  const commands = parsed.commands;
  if (!parsed.complete || commands.filter(remoteClone).length !== 1)
    return false;
  const start = commands.findIndex(remoteClone);
  const clone = commands[start]!;
  // Only the unambiguous clone <url> [directory] form is a proof.
  if (
    clone.words.length < 3 ||
    clone.words.length > 4 ||
    !/^(?:https?:\/\/|git:\/\/|ssh:\/\/|git@)/.test(clone.words[2]!)
  )
    return false;
  const directory =
    clone.words[3] ??
    clone.words[2]!.split("/")
      .at(-1)!
      .replace(/\.git$/, "");
  if (!/^[\w.-]+$/.test(directory)) return false;
  let inside = false,
    pinned = false,
    sawBuild = false;
  for (let i = start + 1; i < commands.length; i++) {
    if (commands[i - 1]!.after !== "&&") return false;
    const command = commands[i]!;
    const words = command.words;
    if (
      !inside &&
      words.length === 2 &&
      words[0] === "cd" &&
      words[1] === directory
    )
      inside = true;
    else if (
      inside &&
      words[0] === "git" &&
      ((words.length === 3 &&
        words[1] === "checkout" &&
        /^[a-f0-9]{40}$/i.test(words[2]!)) ||
        (words.length === 4 &&
          ((words[1] === "reset" && words[2] === "--hard") ||
            (words[1] === "switch" && words[2] === "--detach")) &&
          /^[a-f0-9]{40}$/i.test(words[3]!)))
    )
      pinned = true;
    else if (build(command)) {
      if (!inside || !pinned) return false;
      sawBuild = true;
    } else return false;
  }
  return sawBuild;
}

export function inspectShellSupplyChain(source: string): {
  complete: boolean;
  risks: {
    code:
      | "command_remote_script_execution_candidate"
      | "command_unpinned_remote_source_build_candidate";
    severity: "high" | "medium";
  }[];
} {
  const parsed = shellCommands(source);
  const pending = [parsed];
  let remoteExecution = false,
    unpinnedBuild = false;
  let complete = true;
  while (pending.length) {
    const group = pending.pop()!;
    complete &&= group.complete;
    pending.push(...group.nested);
    const commands = group.commands;
    remoteExecution ||= commands.some(
      (command, index) =>
        (isDownload(command) &&
          command.after === "|" &&
          commands[index + 1] !== undefined &&
          isInterpreter(commands[index + 1]!)) ||
        (isInterpreter(command) && command.downloadSubstitution),
    );
    // A checksum of an unrelated file or an unchecked signature is no proof
    // about the cloned build tree. Retain the candidate unless the narrow,
    // same-repository, success-gated commit pin is established before all builds.
    unpinnedBuild ||=
      commands.some(remoteClone) && commands.some(build) && !pinnedBuild(group);
  }
  return {
    complete,
    risks: [
      ...(remoteExecution
        ? [
            {
              code: "command_remote_script_execution_candidate" as const,
              severity: "high" as const,
            },
          ]
        : []),
      ...(unpinnedBuild
        ? [
            {
              code: "command_unpinned_remote_source_build_candidate" as const,
              severity: "medium" as const,
            },
          ]
        : []),
    ],
  };
}
