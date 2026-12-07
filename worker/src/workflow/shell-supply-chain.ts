type Command = {
  words: string[];
  literals: boolean[];
  after: string;
  downloads: boolean[];
  positions: number[][];
  quotedVectors: boolean[];
  stdinDownloaded: boolean;
  stdinPositions: number[];
  stdinRedirected: boolean;
  stdoutRedirected: boolean;
  stdinScript?: Parsed;
};
type Parsed = {
  commands: Command[];
  nested: Parsed[];
  complete: boolean;
  ownsPositions?: boolean;
};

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
    positions: number[][] = [],
    wordPositions: number[] = [],
    quotedVectors: boolean[] = [],
    wordQuotedVector = false,
    word = "",
    literal = true,
    started = false,
    quote = "";
  let wordDownloaded = false;
  let redirect: "stdin" | "stdout" | "other" | undefined;
  let stdinDownloaded = false;
  let stdinPositions: number[] = [];
  let stdinRedirected = false;
  let stdoutRedirected = false;
  let stdinScript: Parsed | undefined;
  const flushWord = () => {
    if (started) {
      if (redirect) {
        if (
          redirect === "stdin" &&
          !(
            literal &&
            ["/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"].includes(word)
          )
        ) {
          stdinDownloaded = wordDownloaded;
          stdinPositions = wordPositions;
          stdinRedirected = true;
          stdinScript = undefined;
        }
        if (
          redirect === "stdout" &&
          !(
            literal &&
            ["/dev/stdout", "/dev/fd/1", "/proc/self/fd/1"].includes(word)
          )
        )
          stdoutRedirected = literal;
        redirect = undefined;
      } else {
        words.push(word);
        literals.push(literal);
        downloads.push(wordDownloaded);
        positions.push(wordPositions);
        quotedVectors.push(wordQuotedVector && /^(?:\$@|\$\{@\})$/.test(word));
      }
    }
    word = "";
    started = false;
    literal = true;
    wordDownloaded = false;
    wordPositions = [];
    wordQuotedVector = false;
  };
  const flush = (after: string) => {
    flushWord();
    if (words.length)
      result.commands.push({
        words,
        literals,
        downloads,
        positions,
        quotedVectors,
        stdinDownloaded,
        stdinPositions,
        stdinRedirected,
        stdoutRedirected,
        stdinScript,
        after,
      });
    words = [];
    literals = [];
    downloads = [];
    positions = [];
    quotedVectors = [];
    stdinDownloaded = false;
    stdinPositions = [];
    stdinRedirected = false;
    stdoutRedirected = false;
    stdinScript = undefined;
    redirect = undefined;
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
      wordPositions.push(
        ...nested.commands.flatMap((command) => command.positions.flat()),
      );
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
      wordPositions.push(
        ...nested.commands.flatMap((command) => command.positions.flat()),
      );
      word += "$(...)";
      literal = false;
      started = true;
      i = end;
      continue;
    }
    if (ch === "$") {
      const reference = /^\$(?:([0-9])|\{([0-9]+)\}|([@*])|\{([@*])\})/.exec(
        source.slice(i),
      );
      if (reference)
        wordPositions.push(
          reference[3] || reference[4]
            ? -1
            : Number(reference[1] ?? reference[2]),
        );
      if (
        quote === '"' &&
        word === "" &&
        (reference?.[3] === "@" || reference?.[4] === "@")
      )
        wordQuotedVector = true;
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
        shellInvocation({
          words,
          literals,
          downloads,
          positions,
          quotedVectors,
          stdinDownloaded,
          stdinPositions,
          stdinRedirected,
          stdoutRedirected,
          after: "",
        })?.mode === "stdin"
      ) {
        stdinScript = {
          ...shellCommands(source.slice(bodyStart, lineStart), depth + 1),
          ownsPositions: true,
        };
        result.nested.push(stdinScript);
      }
      if (!descriptor) {
        stdinDownloaded = false;
        stdinPositions = [];
        stdinRedirected = true;
      }
      flush("\n");
      i = end;
      continue;
    }
    if (ch === "<" || ch === ">") {
      // Keep redirects out of argv. Descriptor routing and expansion remain
      // partial; only the last supported stdin redirect feeds the script.
      let descriptor: string | undefined;
      if (
        started &&
        literal &&
        /^\d+$/.test(word) &&
        source.slice(i - word.length, i) === word &&
        (i === word.length || /[\s;&|]/.test(source[i - word.length - 1]!))
      ) {
        descriptor = word;
        word = "";
        started = false;
      }
      flushWord();
      result.complete = false;
      redirect =
        ch === "<" && (descriptor === undefined || descriptor === "0")
          ? "stdin"
          : ch === ">" && (descriptor === undefined || descriptor === "1")
            ? "stdout"
            : "other";
      if (ch === ">" && source[i + 1] === ">") i++;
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
    // Sourced file contents are outside this lexical profile.
    if (["source", "."].includes(executable(command))) result.complete = false;
    if (interpreterInputMode(command) === "unknown") result.complete = false;
    if (downloadOutput(command) === "unknown") result.complete = false;
    if (invocation?.mode === "unknown") result.complete = false;
    if (invocation?.mode === "command") {
      const scriptIndex = invocation.scriptIndex!;
      if (!command.literals[scriptIndex]) {
        result.complete = false;
        continue;
      }
      const nested = shellCommands(command.words[scriptIndex]!, depth + 1);
      nested.ownsPositions = true;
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
const downloadOutput = (
  command: Command,
): "stdout" | "file" | "none" | "unknown" | undefined => {
  const name = executable(command);
  if (!["curl", "wget", "fetch"].includes(name)) return;
  if (command.stdoutRedirected) return "file";
  const start = executableIndex(command)!;
  let output: "stdout" | "file" | "unknown" =
    name === "curl" ? "stdout" : "file";
  let urls = 0,
    uncertain = false,
    outputs = 0;
  for (let i = start + 1; i < command.words.length; i++) {
    const word = command.words[i]!;
    if (!command.literals[i]) {
      uncertain = true;
      continue;
    }
    if (word === "--url" && name === "curl") {
      const url = command.words[++i];
      if (url && /^(?:https?|ftps?|sftp|scp):\/\//i.test(url)) urls++;
      else uncertain = true;
      continue;
    }
    const longOutput = name === "wget" ? "--output-document" : "--output";
    const attached =
      name === "wget"
        ? /^-[qvc]*O(.*)$/.exec(word)
        : /^-[fFsSlLkvIqN]*o(.*)$/.exec(word);
    if (word === longOutput || word.startsWith(longOutput + "=") || attached) {
      outputs++;
      const file = word.startsWith(longOutput + "=")
        ? word.slice(longOutput.length + 1)
        : attached?.[1] || command.words[++i];
      const known =
        word.startsWith(longOutput + "=") ||
        Boolean(attached?.[1]) ||
        command.literals[i];
      output =
        !known || file === undefined
          ? "unknown"
          : file === "-"
            ? "stdout"
            : ["/dev/stdout", "/dev/fd/1", "/proc/self/fd/1"].includes(file)
              ? "unknown"
              : "file";
      continue;
    }
    if (
      name === "curl" &&
      (word === "-O" ||
        word === "--remote-name" ||
        word === "--remote-name-all")
    ) {
      output = "file";
      outputs++;
      continue;
    }
    if (word === "--") continue;
    if (
      name === "curl" &&
      /^-[fFsSlLkvIqNO]+$/.test(word) &&
      word.includes("O")
    ) {
      output = "file";
      outputs++;
      continue;
    }
    if (
      (name === "curl" &&
        (/^-[fFsSlLkvIqN]+$/.test(word) ||
          [
            "--silent",
            "--show-error",
            "--location",
            "--fail",
            "--fail-with-body",
            "--insecure",
            "--no-progress-meter",
          ].includes(word))) ||
      (name === "wget" && /^-[qvc]+$/.test(word))
    )
      continue;
    if (word.startsWith("-")) {
      uncertain = true;
      continue;
    }
    if (
      /^(?:https?|ftps?|sftp|scp):\/\//i.test(word) ||
      /^[\w.-]+\.[a-z]{2,}(?:[/:]|$)/i.test(word)
    )
      urls++;
    else if (!/^file:\/\//i.test(word)) uncertain = true;
  }
  if (uncertain || urls > 1 || outputs > 1) return "unknown";
  return urls ? output : "none";
};
const isDownload = (command: Command): boolean =>
  ["stdout", "unknown"].includes(downloadOutput(command) ?? "none");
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
const sourcesStdin = (command: Command): boolean => {
  const start = executableIndex(command);
  return (
    start !== undefined &&
    !command.stdinRedirected &&
    // Only leading assignments may precede a shell builtin. env/sudo execute
    // external programs; a path ending in source is not the builtin either.
    command.words
      .slice(0, start)
      .every((word) => /^[A-Za-z_][A-Za-z0-9_]*=/.test(word)) &&
    command.literals[start] === true &&
    ["source", "."].includes(command.words[start]!) &&
    command.literals[start + 1] === true &&
    command.words[start + 1] === "/dev/stdin"
  );
};
const executesStdin = (command: Command): boolean => {
  if (command.stdinRedirected) return false;
  if (interpreterInputMode(command) === "stdin" || sourcesStdin(command))
    return true;
  const invocation = shellInvocation(command);
  const at = invocation?.scriptIndex;
  if (
    invocation?.mode !== "command" ||
    at === undefined ||
    !command.literals[at]
  )
    return false;
  // A literal shell command can explicitly source its inherited pipe. This
  // preserves the candidate, while shellCommands marks sourcing unsupported.
  return shellCommands(command.words[at]!).commands.some(
    (part, index, parts) =>
      !["|", "|&"].includes(parts[index - 1]?.after ?? "") &&
      sourcesStdin(part),
  );
};

type PositionalBinding = { text?: string; downloaded: boolean };
type ExpansionBudget = { remaining: number; complete: boolean };
const spendExpansion = (budget: ExpansionBudget, work: number): boolean => {
  if (work > budget.remaining) {
    budget.complete = false;
    return false;
  }
  budget.remaining -= work;
  return true;
};
const expandPositions = (
  command: Command,
  inherited: PositionalBinding[],
  budget: ExpansionBudget,
): Command | undefined => {
  let expanded = 0;
  for (let i = 0; i < command.words.length; i++) {
    expanded +=
      command.quotedVectors[i] && inherited.length ? inherited.length - 1 : 1;
    if (expanded > 512) {
      budget.complete = false;
      return;
    }
  }
  for (const positions of [...command.positions, command.stdinPositions])
    for (const position of positions)
      if (!spendExpansion(budget, position === -1 ? inherited.length : 1))
        return;
  if (!spendExpansion(budget, command.words.length + expanded)) return;
  const words: string[] = [],
    literals: boolean[] = [],
    downloads: boolean[] = [];
  const readsDownload = (positions: number[]) =>
    positions.some((position) =>
      position === -1
        ? inherited.slice(1).some((binding) => binding.downloaded)
        : inherited[position]?.downloaded === true,
    );
  for (let i = 0; i < command.words.length; i++) {
    const word = command.words[i]!;
    if (command.quotedVectors[i] && inherited.length) {
      for (const binding of inherited.slice(1)) {
        words.push(binding.text ?? "$(unresolved)");
        literals.push(binding.text !== undefined);
        downloads.push(binding.downloaded);
      }
      continue;
    }
    const exact =
      command.positions[i]?.length === 1 &&
      /^\$(?:([0-9])|\{([0-9]+)\})$/.exec(word);
    const binding = exact ? inherited[Number(exact[1] ?? exact[2])] : undefined;
    words.push(binding?.text ?? word);
    literals.push(binding?.text !== undefined || command.literals[i]!);
    downloads.push(
      command.downloads[i]! ||
        (binding
          ? binding.downloaded
          : readsDownload(command.positions[i] ?? [])),
    );
  }
  return {
    ...command,
    words,
    literals,
    downloads,
    positions: words.map(() => []),
    quotedVectors: words.map(() => false),
    stdinDownloaded:
      command.stdinDownloaded || readsDownload(command.stdinPositions),
    stdinPositions: [],
  };
};

const scriptReadsDownloads = (
  parsed: Parsed,
  bindings: PositionalBinding[],
  depth: number,
  budget: ExpansionBudget,
): boolean => {
  if (depth >= 8) {
    budget.complete = false;
    return bindings.some((binding) => binding.downloaded);
  }
  const pending = [parsed];
  let work = 0;
  while (pending.length && work++ < 512) {
    if (!spendExpansion(budget, 1)) break;
    const group = pending.pop()!;
    if (
      group.commands.some((nested) =>
        downloadedExecutableInput(nested, bindings, depth + 1, budget),
      )
    )
      return true;
    pending.push(...group.nested.filter((nested) => !nested.ownsPositions));
  }
  if (pending.length) budget.complete = false;
  return false;
};

const downloadedExecutableInput = (
  original: Command,
  inherited: PositionalBinding[] = [],
  depth = 0,
  budget: ExpansionBudget = { remaining: 16384, complete: true },
): boolean => {
  // Lexically known executable inputs survive exhaustion of the separate
  // symbolic argument-transfer budget. No expanded argv is allocated here.
  const originalAt = executableIndex(original);
  if (originalAt !== undefined && original.downloads[originalAt]) return true;
  if (isInterpreter(original)) {
    if (executable(original) === "eval" && original.downloads.some(Boolean))
      return true;
    const direct = interpreterInvocation(original);
    if (direct?.mode === "stdin" && original.stdinDownloaded) return true;
    if (
      (direct?.mode === "command" || direct?.mode === "file") &&
      original.downloads[direct.scriptIndex ?? -1]
    )
      return true;
    if (
      !inherited.length &&
      direct?.mode === "unknown" &&
      original.downloads.some(Boolean)
    )
      return true;
  }
  const command = expandPositions(original, inherited, budget);
  if (!command) return false;
  const downloads = command.downloads;
  const executableAt = executableIndex(command);
  if (executableAt !== undefined && downloads[executableAt]) return true;
  if (!isInterpreter(command)) return false;
  if (executable(command) === "eval") return downloads.some(Boolean);
  const invocation = interpreterInvocation(command);
  if (!invocation || invocation.mode === "syntax") return false;
  if (invocation.mode === "stdin") {
    if (command.stdinDownloaded) return true;
    if (!command.stdinScript || !shells.includes(executable(command)))
      return false;
    const start = invocation.scriptIndex ?? command.words.length;
    const bindings = [
      { text: executable(command), downloaded: false },
      ...command.words.slice(start).map((word, i) => ({
        text: command.literals[start + i] ? word : undefined,
        downloaded: downloads[start + i]!,
      })),
    ];
    return scriptReadsDownloads(command.stdinScript, bindings, depth, budget);
  }
  if (invocation.mode === "unknown") return downloads.some(Boolean);
  if (downloads[invocation.scriptIndex ?? -1]) return true;
  if (invocation.mode !== "command" || !shells.includes(executable(command)))
    return false;
  const script = command.words[invocation.scriptIndex ?? -1];
  if (
    !script ||
    !downloads.slice((invocation.scriptIndex ?? 0) + 1).some(Boolean)
  )
    return false;
  // The first word after a -c script is $0; $@/$* begin at $1.
  // Track expansions lexically, so single quotes and escapes stay data.
  const start = invocation.scriptIndex! + 1;
  const bindings = command.words.slice(start).map((word, i) => ({
    text: command.literals[start + i] ? word : undefined,
    downloaded: downloads[start + i]!,
  }));
  if (!spendExpansion(budget, script.length)) return false;
  return scriptReadsDownloads(shellCommands(script), bindings, depth, budget);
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
  const expansionBudget: ExpansionBudget = { remaining: 16384, complete: true };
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
        downloadedExecutableInput(command, [], 0, expansionBudget),
    );
    // A checksum of an unrelated file or an unchecked signature is no proof
    // about the cloned build tree. Retain the candidate unless the narrow,
    // same-repository, success-gated commit pin is established before all builds.
    unpinnedBuild ||=
      commands.some(remoteClone) && commands.some(build) && !pinnedBuild(group);
  }
  return {
    complete: complete && expansionBudget.complete,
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
