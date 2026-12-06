type Command = {
  words: string[];
  literals: boolean[];
  after: string;
  downloads: boolean[];
};
type Parsed = { commands: Command[]; nested: Parsed[]; complete: boolean };

const shells = ["sh", "bash", "zsh", "dash", "ash"];
type ShellInvocation = {
  mode: "stdin" | "command" | "file" | "syntax" | "unknown";
  scriptIndex?: number;
};
function shellInvocation(command: Command): ShellInvocation | undefined {
  const name = executable(command);
  if (!shells.includes(name)) return;
  let stdin = false,
    syntax = false;
  const start = executableIndex(command)!;
  for (let i = start + 1; i < command.words.length; i++) {
    const word = command.words[i]!;
    if (!command.literals[i]) return { mode: "unknown" };
    if (word === "--")
      return {
        mode: syntax
          ? "syntax"
          : stdin || i === command.words.length - 1
            ? "stdin"
            : "file",
        scriptIndex: i + 1,
      };
    if (word === "-")
      return {
        mode: syntax
          ? "syntax"
          : stdin || i === command.words.length - 1
            ? "stdin"
            : "file",
        scriptIndex: i + 1,
      };
    if (/^-[a-zA-Z]+$/.test(word)) {
      if (!/^-[abefhikmnptuvxBCEHPTlsc]+$/.test(word))
        return { mode: "unknown" };
      syntax ||= word.includes("n");
      stdin ||= word.includes("s");
      if (word.includes("c"))
        return { mode: syntax ? "syntax" : "command", scriptIndex: i + 1 };
      continue;
    }
    if (word.startsWith("-") || word.startsWith("+"))
      return { mode: "unknown" };
    return {
      mode: syntax ? "syntax" : stdin ? "stdin" : "file",
      scriptIndex: i,
    };
  }
  return { mode: syntax ? "syntax" : "stdin" };
}

// A small lexical shell profile, not a shell evaluator. Operators inside quoted
// words are data; substitutions are separately parsed as executable syntax.
function shellCommands(source: string, depth = 0): Parsed {
  const result: Parsed = { commands: [], nested: [], complete: depth < 8 };
  if (!result.complete || source.length > 65536) {
    result.complete = false;
    return result;
  }
  let words: string[] = [],
    literals: boolean[] = [],
    downloads: boolean[] = [],
    word = "",
    literal = true,
    started = false,
    quote = "";
  let wordDownloaded = false;
  const flushWord = () => {
    if (started) {
      words.push(word);
      literals.push(literal);
      downloads.push(wordDownloaded);
    }
    word = "";
    started = false;
    literal = true;
    wordDownloaded = false;
  };
  const flush = (after: string) => {
    flushWord();
    if (words.length)
      result.commands.push({ words, literals, downloads, after });
    words = [];
    literals = [];
    downloads = [];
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
        word +=
          quote === '"' && !["$", "`", '"', "\\"].includes(next)
            ? "\\" + next
            : next;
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
      wordDownloaded ||= nested.commands.some(isDownload);
      word += "$(...)";
      literal = false;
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
      wordDownloaded ||= nested.commands.some(isDownload);
      word += "$(...)";
      literal = false;
      started = true;
      i = end;
      continue;
    }
    if (quote === '"') {
      if (ch === '"') quote = "";
      else {
        word += ch;
        if (ch === "$") literal = false;
      }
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
    if (ch === "<" && source[i + 1] === "<") {
      // A supported here-document is input data, not a sequence of commands.
      // For an unknown delimiter/boundary, stop before interpreting its body.
      const descriptor =
        started &&
        literal &&
        /^\d+$/.test(word) &&
        source.slice(i - word.length, i) === word &&
        (i === word.length || /[\s;&|]/.test(source[i - word.length - 1]!));
      // Descriptor routing is outside this stdin-only profile. Its body must
      // not be interpreted as a script, nor its number as a script filename.
      if (descriptor) {
        word = "";
        started = false;
        literal = true;
        result.complete = false;
      }
      flushWord();
      const match =
        /^<<(-?)[ \t]*(?:'([\w.-]+)'|"([\w.-]+)"|([\w.-]+))[ \t]*(?:\r?\n)/.exec(
          source.slice(i),
        );
      if (!match) {
        result.complete = false;
        break;
      }
      const delimiter = match[2] ?? match[3] ?? match[4]!;
      const quoted = match[2] !== undefined || match[3] !== undefined;
      const bodyStart = i + match[0].length;
      let lineStart = bodyStart,
        end = -1;
      while (lineStart <= source.length) {
        const newline = source.indexOf("\n", lineStart);
        const lineEnd = newline < 0 ? source.length : newline;
        let line = source.slice(lineStart, lineEnd).replace(/\r$/, "");
        if (match[1]) line = line.replace(/^\t+/, "");
        if (line === delimiter) {
          end = lineEnd;
          break;
        }
        if (newline < 0) break;
        lineStart = newline + 1;
      }
      if (end < 0) {
        result.complete = false;
        break;
      }
      // Unquoted bodies can execute substitutions. Do not claim full coverage.
      if (!quoted && /[$`\\]/.test(source.slice(bodyStart, lineStart)))
        result.complete = false;
      if (
        !descriptor &&
        shellInvocation({ words, literals, downloads, after: "" })?.mode ===
          "stdin"
      )
        result.nested.push(
          shellCommands(source.slice(bodyStart, lineStart), depth + 1),
        );
      flush("\n");
      i = end;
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
    if (/[`(){}<>]/.test(ch)) result.complete = false;
    if (ch === "$") literal = false;
    word += ch;
    started = true;
  }
  if (quote) result.complete = false;
  flush("");
  for (const command of result.commands) {
    const invocation = shellInvocation(command);
    if (interpreterInputMode(command) === "unknown") result.complete = false;
    if (invocation?.mode === "unknown") result.complete = false;
    if (invocation?.mode === "command") {
      const scriptIndex = invocation.scriptIndex!;
      if (!command.literals[scriptIndex]) {
        result.complete = false;
        continue;
      }
      const nested = shellCommands(command.words[scriptIndex]!, depth + 1);
      result.nested.push(nested);
    }
    // Expansions can change command/argument grammar and positional scripts.
    if (command.literals.some((value) => !value)) result.complete = false;
    if (executableIndex(command) === undefined) result.complete = false;
    if (
      [
        "if",
        "then",
        "elif",
        "else",
        "fi",
        "for",
        "select",
        "while",
        "until",
        "do",
        "done",
        "case",
        "esac",
        "function",
        "!",
        "time",
        "coproc",
        "[[",
        "]]",
        "command",
        "builtin",
        "exec",
        "eval",
      ].includes(executable(command))
    )
      result.complete = false;
  }
  return result;
}

const executableIndex = (command: Command): number | undefined => {
  for (let index = 0; index < command.words.length; index++) {
    const word = command.words[index]!;
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) continue;
    const name = word.split("/").at(-1)!;
    if (["sudo", "env"].includes(name)) continue;
    // Wrapper options require their own argument grammar. Preserve a gap.
    if (word.startsWith("-")) return undefined;
    return index;
  }
  return undefined;
};
const executable = (command: Command): string => {
  const index = executableIndex(command);
  return index === undefined ? "" : command.words[index]!.split("/").at(-1)!;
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
const interpreterInvocation = (
  command: Command,
): ShellInvocation | undefined => {
  const shell = shellInvocation(command);
  if (shell) return shell;
  const name = executable(command);
  const start = executableIndex(command);
  if (start === undefined) return;
  if (["python", "python3"].includes(name)) {
    for (let i = start + 1; i < command.words.length; i++) {
      const word = command.words[i]!;
      if (word === "-") return { mode: "stdin" };
      if (word === "--")
        return {
          mode:
            command.words[i + 1] === undefined || command.words[i + 1] === "-"
              ? "stdin"
              : "file",
          scriptIndex: i + 1,
        };
      if (!command.literals[i]) return { mode: "unknown" };
      // These flags change buffering, diagnostics or interpreter settings,
      // without choosing another input interface (CPython 3.12 CLI).
      if (/^-[bBdEIOPqRsSuv]+$/.test(word)) continue;
      if (/^-(?:c|m)/.test(word))
        return { mode: "command", scriptIndex: word.length === 2 ? i + 1 : i };
      if (["-h", "-?", "--help", "-V", "-VV", "--version"].includes(word))
        return { mode: "syntax" };
      if (word.startsWith("-")) return { mode: "unknown" };
      return { mode: "file", scriptIndex: i };
    }
    return { mode: "stdin" };
  }
  if (!["perl", "node", "ruby"].includes(name)) return;
  const argument = command.words[start + 1];
  return argument === undefined || argument === "-"
    ? { mode: "stdin" }
    : !command.literals[start + 1] || argument.startsWith("-")
      ? { mode: "unknown" }
      : { mode: "file", scriptIndex: start + 1 };
};
const interpreterInputMode = (
  command: Command,
): ShellInvocation["mode"] | undefined => interpreterInvocation(command)?.mode;
const executesStdin = (command: Command): boolean =>
  interpreterInputMode(command) === "stdin";

const downloadedExecutableInput = (command: Command): boolean => {
  if (!isInterpreter(command)) return false;
  if (executable(command) === "eval") return command.downloads.some(Boolean);
  const invocation = interpreterInvocation(command);
  if (
    !invocation ||
    invocation.mode === "syntax" ||
    invocation.mode === "stdin"
  )
    return false;
  if (invocation.mode === "unknown") return command.downloads.some(Boolean);
  if (command.downloads[invocation.scriptIndex ?? -1]) return true;
  if (invocation.mode !== "command" || !shells.includes(executable(command)))
    return false;
  const script = command.words[invocation.scriptIndex ?? -1];
  if (
    !script ||
    !command.downloads.slice((invocation.scriptIndex ?? 0) + 1).some(Boolean)
  )
    return false;
  // Literal shells can execute positional parameters; echo/data arguments do
  // not become executable inputs merely because their value was downloaded.
  const positional = /\$(?:[0-9@*]|\{[0-9@*]\})/;
  return shellCommands(script).commands.some((nested) => {
    const index = executableIndex(nested);
    if (index === undefined)
      return nested.words.some((word) => positional.test(word));
    if (!nested.literals[index] && positional.test(nested.words[index]!))
      return true;
    if (executable(nested) === "eval")
      return nested.words
        .slice(index + 1)
        .some((word) => positional.test(word));
    const next = interpreterInvocation(nested);
    return Boolean(
      next &&
      (next.mode === "unknown" ||
        positional.test(nested.words[next.scriptIndex ?? -1] ?? "")),
    );
  });
};
const effectiveWords = (command: Command): string[] => {
  const index = executableIndex(command);
  return index === undefined
    ? []
    : [executable(command), ...command.words.slice(index + 1)];
};
const remoteClone = (command: Command): boolean => {
  const words = effectiveWords(command);
  return (
    words[0] === "git" &&
    words[1] === "clone" &&
    words.some((word) => /^(?:https?:\/\/|git:\/\/|ssh:\/\/|git@)/i.test(word))
  );
};
const build = (command: Command): boolean => {
  const words = effectiveWords(command);
  return (
    /^(?:make|cmake|ninja|meson|configure)$/.test(words[0] ?? "") ||
    /^(?:cargo (?:build|install)|pip3? install|npm (?:install|ci|run build)|pnpm (?:install|build)|yarn (?:install|build)|go (?:build|install)|python3? setup\.py)\b/.test(
      words.join(" "),
    )
  );
};

function pinnedBuild(parsed: Parsed): boolean {
  const commands = parsed.commands;
  if (!parsed.complete || commands.filter(remoteClone).length !== 1)
    return false;
  const start = commands.findIndex(remoteClone);
  // An earlier OR/conditional list can skip the clone yet run later commands.
  if (start !== 0) return false;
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
      // Candidate observations unwrap simple executables; integrity proofs
      // retain the narrower unwrapped build-command profile.
      if (executableIndex(command) !== 0) return false;
      if (
        words[0] === "make" &&
        words.slice(1).some((word) => !/^[\w.][\w.-]*$/.test(word))
      )
        return false;
      // Flags, alternate source paths and package operands can build another
      // tree. Suppress only the reviewed current-directory build forms.
      if (
        !/^(?:make(?: [\w.-]+)*|cmake \.|ninja|meson setup [\w.-]+|\.\/configure|cargo build|pip3? install \.|npm (?:ci|install|run build)|pnpm (?:install|build)|yarn(?: (?:install|build))?|go (?:build|install)|python3? setup\.py (?:build|install))$/.test(
          words.join(" "),
        )
      )
        return false;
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
          executesStdin(commands[index + 1]!)) ||
        downloadedExecutableInput(command),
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
