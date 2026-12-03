/** One possible unknown-key write; its exclusions apply only to this write. */
export interface CandidateWrite<T> {
  value: T;
  excludedKeys?: ReadonlySet<string>;
  /** Exact array index, when this candidate is not an unknown-key write. */
  arrayIndex?: number;
}

// Keep the mask genuinely read-only at runtime as well as through its type.
// Each partition owns its mask; values deliberately retain reference identity.
class ImmutableKeys implements ReadonlySet<string> {
  readonly #keys: Set<string>;

  constructor(keys: Iterable<string>) {
    this.#keys = new Set(keys);
    Object.freeze(this);
  }

  get size(): number {
    return this.#keys.size;
  }

  has(key: string): boolean {
    return this.#keys.has(key);
  }

  entries() {
    return this.#keys.entries();
  }

  keys() {
    return this.#keys.keys();
  }

  values() {
    return this.#keys.values();
  }

  [Symbol.iterator]() {
    return this.#keys[Symbol.iterator]();
  }

  forEach(
    callback: (value: string, value2: string, set: ReadonlySet<string>) => void,
    thisArg?: unknown,
  ): void {
    for (const key of this.#keys) callback.call(thisArg, key, key, this);
  }
}

export function candidateWrite<T>(
  value: T,
  keys?: Iterable<string>,
  arrayIndex?: number,
): CandidateWrite<T> {
  const excludedKeys = keys ? new ImmutableKeys(keys) : undefined;
  return Object.freeze({
    value,
    ...(excludedKeys?.size ? { excludedKeys } : {}),
    ...(arrayIndex !== undefined ? { arrayIndex } : {}),
  });
}

/** A later definite overwrite masks earlier writes without mutating them. */
export function maskCandidateWrites<T>(
  writes: readonly CandidateWrite<T>[],
  keys: Iterable<string>,
): CandidateWrite<T>[] {
  const added = [...keys];
  return writes.map((write) =>
    candidateWrite(
      write.value,
      [...(write.excludedKeys ?? []), ...added],
      write.arrayIndex,
    ),
  );
}

export function candidateWritesAt<T>(
  writes: readonly CandidateWrite<T>[],
  key: string,
  globalExcluded?: ReadonlySet<string>,
): CandidateWrite<T>[] {
  if (globalExcluded?.has(key)) return [];
  return writes.filter(
    (write) =>
      !write.excludedKeys?.has(key) &&
      (write.arrayIndex === undefined || String(write.arrayIndex) === key),
  );
}

export function candidateValuesAt<T>(
  writes: readonly CandidateWrite<T>[],
  key: string,
  globalExcluded?: ReadonlySet<string>,
): T[] {
  return candidateWritesAt(writes, key, globalExcluded).map(
    (write) => write.value,
  );
}

export function mapCandidateWrites<T, U>(
  writes: readonly CandidateWrite<T>[],
  mapValue: (value: T, index: number) => U,
): CandidateWrite<U>[] {
  return writes.map((write, index) =>
    candidateWrite(
      mapValue(write.value, index),
      write.excludedKeys,
      write.arrayIndex,
    ),
  );
}

/** Array rest drops named properties and shifts canonical array-index masks. */
export function remapArrayWriteKeys<T>(
  writes: readonly CandidateWrite<T>[],
  start: number,
): CandidateWrite<T>[] {
  if (!Number.isSafeInteger(start) || start < 0)
    throw new RangeError("Array rest start must be a nonnegative safe integer");
  return writes
    .filter(
      (write) =>
        write.arrayIndex === undefined ||
        (write.arrayIndex >= start &&
          !write.excludedKeys?.has(String(write.arrayIndex))),
    )
    .map((write) => {
      const shifted: string[] = [];
      for (const key of write.excludedKeys ?? []) {
        if (!/^(?:0|[1-9]\d*)$/.test(key)) continue;
        const index = Number(key);
        if (index < 4294967295 && index >= start)
          shifted.push(String(index - start));
      }
      return candidateWrite(
        write.value,
        shifted,
        write.arrayIndex === undefined ? undefined : write.arrayIndex - start,
      );
    });
}
