/** Node util subset for the browser playground: what the SAML libraries and emulators call. */

const warned = new Set<string>();

/** Wraps `fn` so its first call warns once per deprecation code, like node's util.deprecate. */
export function deprecate<T extends (...args: never[]) => unknown>(fn: T, message: string, code?: string): T {
  const key = code ?? message;
  return function (this: unknown, ...args: Parameters<T>) {
    if (!warned.has(key)) {
      warned.add(key);
      console.warn(`[${code ?? "DEP"}] DeprecationWarning: ${message}`);
    }
    return fn.apply(this, args);
  } as T;
}

const custom = Symbol.for("nodejs.util.promisify.custom");

type Callback = (error: unknown, value?: unknown) => void;

/** Turns a callback-last function into one that returns a promise, honoring `promisify.custom` like node. */
export function promisify(fn: (...args: never[]) => unknown): (...args: unknown[]) => Promise<unknown> {
  const own = (fn as { [custom]?: (...args: unknown[]) => Promise<unknown> })[custom];
  if (typeof own === "function") return own;
  return function (this: unknown, ...args: unknown[]) {
    return new Promise((resolve, reject) => {
      const callback: Callback = (error, value) => (error ? reject(error) : resolve(value));
      (fn as (...all: unknown[]) => unknown).apply(this, [...args, callback]);
    });
  };
}
promisify.custom = custom;
