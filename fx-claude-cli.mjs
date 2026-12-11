import * as NodeCrypto from "node:crypto";
import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import * as NFS from "node:fs";
import { appendFileSync, closeSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import * as OS from "node:os";
import { homedir } from "node:os";
import * as Path from "node:path";
import path, { join } from "node:path";
import * as NodeChildProcess from "node:child_process";
import { spawn } from "node:child_process";
import { connect } from "node:net";
import { PassThrough } from "node:stream";
import * as NodeUrl from "node:url";
import http, * as http$1 from "node:http";
import * as https from "node:https";
//#region src/access-token.ts
/**
* The secret a client presents to the server as `Authorization: Bearer <token>`.
*
* One token per user, kept in an owner-only file beside the traces. The
* server and fx's auth command (`src/fx-auth.ts`) both read it from there,
* so a server restart keeps the token fx already holds.
*/
/** Owner-only modes for the state directory and the token file. */
const DIRECTORY_MODE = 448;
const FILE_MODE = 384;
/** The server's state directory: `$XDG_STATE_HOME/fx-claude-cli`, or `~/.local/state/fx-claude-cli`. */
const stateDirectory = (env) => path.join(env.XDG_STATE_HOME || path.join(homedir(), ".local", "state"), "fx-claude-cli");
/** Where the token lives. */
const accessTokenPath = (env) => path.join(stateDirectory(env), "access-token");
const isMissing = (cause) => cause instanceof Error && "code" in cause && cause.code === "ENOENT";
const isTaken = (cause) => cause instanceof Error && "code" in cause && cause.code === "EEXIST";
/**
* The token at `file`, created on first use. Two processes creating it at
* once agree: only one write succeeds, and the other reads that one.
*/
function loadAccessToken(file) {
	try {
		return readFileSync(file, "utf8").trim();
	} catch (cause) {
		if (!isMissing(cause)) throw cause;
	}
	mkdirSync(path.dirname(file), {
		recursive: true,
		mode: DIRECTORY_MODE
	});
	try {
		writeFileSync(file, randomBytes(32).toString("hex"), {
			flag: "wx",
			mode: FILE_MODE
		});
	} catch (cause) {
		if (!isTaken(cause)) throw cause;
	}
	return readFileSync(file, "utf8").trim();
}
/** Whether an `Authorization` header carries `token`, compared in constant time. */
function isAuthorized(header, token) {
	const presented = Buffer.from(header ?? "");
	const expected = Buffer.from(`Bearer ${token}`);
	return presented.length === expected.length && timingSafeEqual(presented, expected);
}
//#endregion
//#region src/account-models.ts
/** Claude Code's context-window marker on a model id: `claude-fable-5-1[1m]`. */
const CONTEXT_MARKER = /\[([^\]]*)\]$/;
const withoutContextMarker = (id) => id.replace(CONTEXT_MARKER, "");
/** The model id one picker entry stands for, or undefined for a bare alias. */
function accountModelId(model) {
	const id = withoutContextMarker(model.resolvedModel ?? model.value).trim();
	return id.startsWith("claude-") ? id : void 0;
}
/** The distinct model ids the account offers, in the CLI's order. */
function accountModelIds(account) {
	const ids = /* @__PURE__ */ new Set();
	for (const model of account) {
		const id = accountModelId(model);
		if (id !== void 0) ids.add(id);
	}
	return [...ids];
}
/** The account's models, one per model id, in the CLI's order. */
function accountModels(account) {
	return accountModelIds(account).map((id) => {
		const entry = account.find((model) => accountModelId(model) === id);
		return {
			id,
			displayName: entry === void 0 || withoutContextMarker(entry.value) !== id || entry.displayName === void 0 ? id : entry.displayName
		};
	});
}
//#endregion
//#region src/fx-auth.ts
/**
* fx's auth command for the claude-cli mod: `node fx-claude-cli.mjs fx-auth <port>`.
*
* fx runs it before a model request whenever it holds no fresh token
* (`"auth": {"type": "command"}` in `mod/mod.json`), with the mod folder as
* its working directory and 30 seconds to answer. It makes sure a server
* listens on the port, starting one detached when none does, and prints the
* access token as `{"token", "expires_at"}`.
*
* The short expiry is what keeps the server up: fx asks again every few
* minutes, and a server that died since is started again. A 401 also makes
* fx ask again at once.
*/
/** How long fx keeps a token before it runs this command again. */
const TOKEN_LIFETIME_S = 300;
/** How long a started server has to listen; fx gives the whole command 30s. */
const READY_TIMEOUT_MS = 15e3;
const READY_POLL_MS = 100;
const CONNECT_TIMEOUT_MS = 1e3;
const isListening = (port) => new Promise((resolve) => {
	const socket = connect({
		host: "127.0.0.1",
		port,
		timeout: CONNECT_TIMEOUT_MS
	});
	socket.once("connect", () => {
		socket.destroy();
		resolve(true);
	});
	const down = () => {
		socket.destroy();
		resolve(false);
	};
	socket.once("error", down);
	socket.once("timeout", down);
});
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
/**
* Start `node <entry> <port>` in its own session, logging to `logFile`, and
* wait until something listens on the port. A server that exits first lost
* the port to another one started at the same moment, which counts as up.
*/
async function startServer(entry, port, logFile) {
	mkdirSync(path.dirname(logFile), {
		recursive: true,
		mode: 448
	});
	const log = openSync(logFile, "a", 384);
	const server = spawn(process.execPath, [entry, String(port)], {
		detached: true,
		stdio: [
			"ignore",
			log,
			log
		]
	});
	closeSync(log);
	let hasExited = false;
	server.once("exit", () => {
		hasExited = true;
	});
	server.once("error", () => {
		hasExited = true;
	});
	server.unref();
	const deadline = Date.now() + READY_TIMEOUT_MS;
	while (Date.now() < deadline) {
		if (await isListening(port)) return;
		if (hasExited) break;
		await pause(READY_POLL_MS);
	}
	if (await isListening(port)) return;
	throw new Error(`fx-claude-cli: the server on 127.0.0.1:${port} did not start${hasExited ? " (it exited)" : ` within ${READY_TIMEOUT_MS / 1e3}s`}. Its log is ${logFile}.`);
}
/**
* Make sure the server listens on `port`, then return the token for fx.
*
* @param entry - The script that serves when run as `node <entry> <port>`.
* @param now - Seconds since the epoch, for the token's expiry.
*/
async function fxAuth(entry, port, env, now) {
	const token = loadAccessToken(accessTokenPath(env));
	if (!await isListening(port)) await startServer(entry, port, path.join(stateDirectory(env), "server.log"));
	return {
		token,
		expires_at: now + TOKEN_LIFETIME_S
	};
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Pipeable.js
/**
* The `Pipeable` module defines the shared interface and implementation helpers
* for values that support Effect-style method chaining with `.pipe(...)`.
*
* A `Pipeable` value can pass itself through a sequence of unary functions from
* left to right, so code can be written as `value.pipe(f, g, h)` instead of
* deeply nesting calls. This is the method form used by many Effect data types
* to compose transformations, validations, and effectful operations while
* keeping the original value as the starting point of the pipeline.
*
* @stability stable
* @since 2.0.0
*/
/**
* Applies a `pipe` method's variadic arguments to an initial value from left
* to right.
*
* **When to use**
*
* Use to implement a custom `.pipe(...)` method from JavaScript's `arguments`
* object.
*
* **Details**
*
* This helper is intended for implementing `Pipeable.pipe` methods that
* receive JavaScript's `arguments` object. With no functions it returns the
* original value; otherwise it feeds each result into the next function.
*
* **Example** (Implementing a pipe method)
*
* ```ts import.meta.vitest
* import { Pipeable } from "effect"
*
* class NumberBox {
*   constructor(readonly value: number) {}
*
*   pipe(..._fns: ReadonlyArray<(value: number) => number>): number {
*     return Pipeable.pipeArguments(this.value, arguments) as number
*   }
* }
*
* const result = new NumberBox(5).pipe(
*   (n) => n + 2,
*   (n) => n * 3
* )
* result // => 21
* ```
*
* @stability stable
* @category combinators
* @since 2.0.0
*/
const pipeArguments = (self, args) => {
	switch (args.length) {
		case 0: return self;
		case 1: return args[0](self);
		case 2: return args[1](args[0](self));
		case 3: return args[2](args[1](args[0](self)));
		case 4: return args[3](args[2](args[1](args[0](self))));
		case 5: return args[4](args[3](args[2](args[1](args[0](self)))));
		case 6: return args[5](args[4](args[3](args[2](args[1](args[0](self))))));
		case 7: return args[6](args[5](args[4](args[3](args[2](args[1](args[0](self)))))));
		case 8: return args[7](args[6](args[5](args[4](args[3](args[2](args[1](args[0](self))))))));
		case 9: return args[8](args[7](args[6](args[5](args[4](args[3](args[2](args[1](args[0](self)))))))));
		default: {
			let ret = self;
			for (let i = 0, len = args.length; i < len; i++) ret = args[i](ret);
			return ret;
		}
	}
};
/**
* Reusable prototype that implements `Pipeable.pipe`.
*
* **When to use**
*
* Use when classes or object prototypes can reuse this value when they need the
* standard pipe implementation backed by `pipeArguments`.
*
* @stability stable
* @category prototypes
* @since 3.15.0
*/
const Prototype$1 = { pipe() {
	return pipeArguments(this, arguments);
} };
/**
* Provides a base constructor whose instances implement the standard `Pipeable.pipe`
* method.
*
* **When to use**
*
* Use when you need to define a class that supports Effect-style method
* chaining through `.pipe(...)`.
*
* @stability stable
* @category constructors
* @since 3.15.0
*/
const Class$1 = /*#__PURE__*/ function() {
	function PipeableBase() {}
	PipeableBase.prototype = Prototype$1;
	return PipeableBase;
}();
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Function.js
/**
* Creates a function that can be called in data-first style or data-last
* (`pipe`-friendly) style.
*
* **When to use**
*
* Use to expose one implementation through both direct and `pipe`-friendly
* call styles.
*
* **Details**
*
* Pass either the arity of the uncurried function or a predicate that decides
* whether the current call is data-first. Arity is the common case. Use a
* predicate when optional arguments make arity ambiguous.
*
* **Example** (Selecting data-first or data-last style by arity)
*
* ```ts import.meta.vitest
* import { Function, pipe } from "effect"
*
* const sum = Function.dual<
*   (that: number) => (self: number) => number,
*   (self: number, that: number) => number
* >(2, (self, that) => self + that)
*
* sum(2, 3) // => 5
* pipe(2, sum(3)) // => 5
* ```
*
* **Example** (Defining overloads with call signatures)
*
* ```ts import.meta.vitest
* import { Function, pipe } from "effect"
*
* const sum: {
*   (that: number): (self: number) => number
*   (self: number, that: number): number
* } = Function.dual(2, (self: number, that: number): number => self + that)
*
* sum(2, 3) // => 5
* pipe(2, sum(3)) // => 5
* ```
*
* **Example** (Selecting data-first or data-last style with a predicate)
*
* ```ts import.meta.vitest
* import { Function, pipe } from "effect"
*
* const sum = Function.dual<
*   (that: number) => (self: number) => number,
*   (self: number, that: number) => number
* >(
*   (args) => args.length === 2,
*   (self, that) => self + that
* )
*
* sum(2, 3) // => 5
* pipe(2, sum(3)) // => 5
* ```
*
* @stability stable
* @category combinators
* @since 2.0.0
*/
const dual = function(arity, body) {
	if (typeof arity === "function") return function() {
		return arity(arguments) ? body.apply(this, arguments) : (self) => body(self, ...arguments);
	};
	switch (arity) {
		case 0:
		case 1: throw new RangeError(`Invalid arity ${arity}`);
		case 2: return function(a, b) {
			if (arguments.length >= 2) return body(a, b);
			return function(self) {
				return body(self, a);
			};
		};
		case 3: return function(a, b, c) {
			if (arguments.length >= 3) return body(a, b, c);
			return function(self) {
				return body(self, a, b);
			};
		};
		default: return function() {
			if (arguments.length >= arity) return body.apply(this, arguments);
			const args = arguments;
			return function(self) {
				return body(self, ...args);
			};
		};
	}
};
/**
* Returns its input argument unchanged.
*
* **When to use**
*
* Use to return a value unchanged where a function is required.
*
* **Example** (Returning the same value)
*
* ```ts import.meta.vitest
* import { identity } from "effect"
*
* identity(5) // => 5
* ```
*
* @stability stable
* @category combinators
* @since 2.0.0
*/
const identity = (a) => a;
/**
* Creates a zero-argument function that always returns the provided value.
*
* **When to use**
*
* Use when you need a thunk or callback that returns the same value on every
* invocation.
*
* **Example** (Creating a constant thunk)
*
* ```ts import.meta.vitest
* import { Function } from "effect"
*
* const constNull = Function.constant(null)
*
* constNull() // => null
* constNull() // => null
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const constant = (value) => () => value;
/**
* Returns `true` when called.
*
* **When to use**
*
* Use when you need a thunk that returns `true` on every invocation.
*
* **Example** (Returning true from a thunk)
*
* ```ts import.meta.vitest
* import { Function } from "effect"
*
* Function.constTrue() // => true
* ```
*
* @stability stable
* @category constants
* @since 2.0.0
*/
const constTrue = /*#__PURE__*/ constant(true);
/**
* Returns `false` when called.
*
* **When to use**
*
* Use when you need a thunk that returns `false` on every invocation.
*
* **Example** (Returning false from a thunk)
*
* ```ts import.meta.vitest
* import { Function } from "effect"
*
* Function.constFalse() // => false
* ```
*
* @stability stable
* @category constants
* @since 2.0.0
*/
const constFalse = /*#__PURE__*/ constant(false);
/**
* Returns `undefined` when called.
*
* **When to use**
*
* Use when you need a thunk that returns `undefined` on every invocation.
*
* **Example** (Returning undefined from a thunk)
*
* ```ts import.meta.vitest
* import { Function } from "effect"
*
* Function.constUndefined() // => undefined
* ```
*
* @stability stable
* @category constants
* @since 2.0.0
*/
const constUndefined = /*#__PURE__*/ constant(void 0);
/**
* Returns no meaningful value when called.
*
* **When to use**
*
* Use when you need a thunk that is called only for its effect and has no
* meaningful return value.
*
* **Example** (Returning void from a thunk)
*
* ```ts import.meta.vitest
* import { Function } from "effect"
*
* Function.constVoid() // => undefined
* ```
*
* @stability stable
* @category constants
* @since 2.0.0
*/
const constVoid = constUndefined;
function pipe(a, ...args) {
	return pipeArguments(a, args);
}
/**
* Creates a memoized function whose input is an object, caching results by
* object identity.
*
* **When to use**
*
* Use to reuse the result of a synchronous computation whose output is stable
* for a given object reference.
*
* **Details**
*
* Each memoized wrapper owns a private `WeakMap` keyed by object identity.
*
* **Gotchas**
*
* `undefined` is reserved to represent a cache miss and is therefore not
* supported as a return value.
*
* Structurally equal objects do not share cache entries. If the same object is
* mutated after its first call, later calls still return the cached result for
* that reference.
*
* @stability stable
* @category caching
* @since 4.0.0
*/
function memoize(f) {
	const cache = /* @__PURE__ */ new WeakMap();
	return (a) => {
		const cached = cache.get(a);
		if (cached !== void 0) return cached;
		const result = f(a);
		cache.set(a, result);
		return result;
	};
}
/**
* Creates a memoized idempotent object transformation that caches both inputs
* and their outputs by object identity.
*
* **When to use**
*
* Use when an object transformation is idempotent and its output can be safely
* reused as a fixed point.
*
* **Details**
*
* After computing an input, the returned function caches both the input and
* the output. Calling it with either reference returns the output without
* invoking the supplied function again.
*
* **Gotchas**
*
* The returned function treats each computed output as a fixed point. If
* applying the supplied function to an output would produce an observably
* different value, this memoization changes that behavior.
*
* @see {@link memoize} for memoizing functions without an idempotence requirement
* @stability stable
* @category caching
* @since 4.0.0
*/
function memoizeIdempotent(f) {
	const cache = /* @__PURE__ */ new WeakMap();
	return (a) => {
		const cached = cache.get(a);
		if (cached !== void 0) return cached;
		const result = f(a);
		cache.set(a, result);
		if (result !== a) cache.set(result, result);
		return result;
	};
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/equal.js
/** @internal */
const getAllObjectKeys = (obj) => {
	const keys = new Set(Reflect.ownKeys(obj));
	if (obj.constructor === Object) return keys;
	if (obj instanceof Error) keys.delete("stack");
	const proto = Object.getPrototypeOf(obj);
	let current = proto;
	while (current !== null && current !== Object.prototype) {
		const ownKeys = Reflect.ownKeys(current);
		for (let i = 0; i < ownKeys.length; i++) keys.add(ownKeys[i]);
		current = Object.getPrototypeOf(current);
	}
	if (keys.has("constructor") && typeof obj.constructor === "function" && proto === obj.constructor.prototype) keys.delete("constructor");
	return keys;
};
/** @internal */
const byReferenceInstances = /*#__PURE__*/ new WeakSet();
/** @internal */
const viewBytes = (view) => new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/hash.js
/**
* Back-edge count used to avoid caching entry-point-dependent hashes.
*
* @internal
*/
let backEdges = 0;
/** @internal */
const addBackEdge = () => {
	backEdges++;
};
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Predicate.js
/**
* Defines runtime checks for values.
*
* A `Predicate<A>` returns `true` or `false` for an `A`. A
* `Refinement<A, B>` is a predicate that also narrows the TypeScript type when
* it succeeds. This module includes guards for common JavaScript values,
* property and tag checks, tuple and struct checks, boolean combinators, and
* helpers for composing predicates and refinements.
*
* @stability stable
* @since 2.0.0
*/
/**
* Checks whether a value is a `string`.
*
* **When to use**
*
* Use when you need a `Predicate` guard to narrow an `unknown` value to a
* string.
*
* **Details**
*
* Uses `typeof input === "string"`.
*
* **Example** (Guarding strings)
*
* ```ts import.meta.vitest
* import { Predicate } from "effect"
*
* const data: unknown = "hi"
*
* if (Predicate.isString(data)) {
*   data.toUpperCase() // => "HI"
* }
* ```
*
* @see {@link isNumber}
* @see {@link isBoolean}
* @see {@link Refinement}
* @stability stable
* @category guards
* @since 2.0.0
*/
function isString$1(input) {
	return typeof input === "string";
}
/**
* Checks whether a value is a `number`.
*
* **When to use**
*
* Use when you need a `Predicate` guard to narrow an `unknown` value to a
* number.
*
* **Details**
*
* Uses `typeof input === "number"` and does not exclude `NaN` or `Infinity`.
*
* **Example** (Guarding numbers)
*
* ```ts import.meta.vitest
* import { Predicate } from "effect"
*
* const data: unknown = 42
*
* if (Predicate.isNumber(data)) {
*   data + 1 // => 43
* }
* ```
*
* @see {@link isBigInt}
* @see {@link isString}
* @stability stable
* @category guards
* @since 2.0.0
*/
function isNumber(input) {
	return typeof input === "number";
}
/**
* Checks whether a value is a `boolean`.
*
* **When to use**
*
* Use when you need a `Predicate` guard to narrow an `unknown` value to a
* boolean.
*
* **Details**
*
* Uses `typeof input === "boolean"`.
*
* **Example** (Guarding booleans)
*
* ```ts import.meta.vitest
* import { Predicate } from "effect"
*
* const data: unknown = true
*
* if (Predicate.isBoolean(data)) {
*   data ? "yes" : "no" // => "yes"
* }
* ```
*
* @see {@link isString}
* @see {@link isNumber}
* @stability stable
* @category guards
* @since 2.0.0
*/
function isBoolean(input) {
	return typeof input === "boolean";
}
/**
* Checks whether a value is a `symbol`.
*
* **When to use**
*
* Use when you need a `Predicate` guard to narrow an `unknown` value to a
* symbol.
*
* **Details**
*
* Uses `typeof input === "symbol"`.
*
* **Example** (Guarding symbols)
*
* ```ts import.meta.vitest
* import { Predicate } from "effect"
*
* const data: unknown = Symbol.for("id")
*
* if (Predicate.isSymbol(data)) {
*   data.description // => "id"
* }
* ```
*
* @see {@link isPropertyKey}
* @stability stable
* @category guards
* @since 2.0.0
*/
function isSymbol(input) {
	return typeof input === "symbol";
}
/**
* Checks whether a value is a valid `PropertyKey` (string, number, or symbol).
*
* **When to use**
*
* Use when you need a `Predicate` guard for unknown property keys before
* indexing.
*
* **Details**
*
* Uses `isString`, `isNumber`, and `isSymbol`.
*
* **Example** (Guarding property keys)
*
* ```ts import.meta.vitest
* import { Predicate } from "effect"
*
* const key: unknown = "name"
* const obj: Record<PropertyKey, unknown> = { name: "Ada" }
*
* if (Predicate.isPropertyKey(key) && key in obj) {
*   obj[key] // => "Ada"
* }
* ```
*
* @see {@link isString}
* @see {@link isNumber}
* @see {@link isSymbol}
* @stability stable
* @category guards
* @since 4.0.0
*/
function isPropertyKey(u) {
	return isString$1(u) || isNumber(u) || isSymbol(u);
}
/**
* Checks whether a value is a `function`.
*
* **When to use**
*
* Use when you need a `Predicate` guard to narrow an `unknown` value to a
* callable function.
*
* **Details**
*
* Uses `typeof input === "function"`.
*
* **Example** (Guarding functions)
*
* ```ts import.meta.vitest
* import { Predicate } from "effect"
*
* const data: unknown = () => 1
*
* if (Predicate.isFunction(data)) {
*   data() // => 1
* }
* ```
*
* @see {@link isObjectKeyword}
* @stability stable
* @category guards
* @since 2.0.0
*/
function isFunction(input) {
	return typeof input === "function";
}
/**
* Checks whether a value is `undefined`.
*
* **When to use**
*
* Use when you need a `Predicate` guard for values that are exactly
* `undefined`.
*
* **Details**
*
* Uses `input === undefined`.
*
* **Example** (Guarding undefined values)
*
* ```ts import.meta.vitest
* import { Predicate } from "effect"
*
* const data: unknown = undefined
*
* Predicate.isUndefined(data) // => true
* ```
*
* @see {@link isNotUndefined}
* @see {@link isNullish}
* @stability stable
* @category guards
* @since 2.0.0
*/
function isUndefined(input) {
	return input === void 0;
}
/**
* Checks whether a value is not `undefined`.
*
* **When to use**
*
* Use when you need a `Predicate` refinement that filters out `undefined`
* while preserving other falsy values.
*
* **Details**
*
* Returns a refinement that excludes `undefined`.
*
* **Example** (Filtering undefined values)
*
* ```ts import.meta.vitest
* import { Predicate } from "effect"
*
* const values = [1, undefined, 2]
* const defined = values.filter(Predicate.isNotUndefined) // => [1, 2]
* ```
*
* @see {@link isUndefined}
* @see {@link isNotNullish}
* @stability stable
* @category guards
* @since 2.0.0
*/
function isNotUndefined(input) {
	return input !== void 0;
}
/**
* Checks whether a value is not `null`.
*
* **When to use**
*
* Use when you need a `Predicate` refinement that filters out `null` while
* preserving other falsy values.
*
* **Details**
*
* Returns a refinement that excludes `null`.
*
* **Example** (Filtering null values)
*
* ```ts import.meta.vitest
* import { Predicate } from "effect"
*
* const values = [1, null, 2]
* const nonNull = values.filter(Predicate.isNotNull) // => [1, 2]
* ```
*
* @see {@link isNull}
* @see {@link isNotNullish}
* @stability stable
* @category guards
* @since 2.0.0
*/
function isNotNull(input) {
	return input !== null;
}
/**
* Checks whether a value is not `null` and not `undefined`.
*
* **When to use**
*
* Use when you need a `Predicate` refinement that filters out nullish values
* but keeps other falsy ones.
*
* **Details**
*
* Uses `input != null`.
*
* **Example** (Filtering non-nullish values)
*
* ```ts import.meta.vitest
* import { Predicate } from "effect"
*
* const values = [0, null, "", undefined]
* const present = values.filter(Predicate.isNotNullish) // => [0, ""]
* ```
*
* @see {@link isNullish}
* @see {@link isNotNull}
* @see {@link isNotUndefined}
* @stability stable
* @category guards
* @since 4.0.0
*/
function isNotNullish(input) {
	return input != null;
}
/**
* Type guard that always returns `true`.
*
* **When to use**
*
* Use when you need a `Predicate` that always accepts, e.g. as a placeholder.
*
* **Example** (Matching every value)
*
* ```ts import.meta.vitest
* import { Predicate } from "effect"
*
* Predicate.isUnknown(123) // => true
* ```
*
* @see {@link isNever}
* @stability stable
* @category guards
* @since 2.0.0
*/
function isUnknown(_) {
	return true;
}
/**
* Checks whether a value is an `object` in the JavaScript sense (objects, arrays, functions).
*
* **When to use**
*
* Use when you need a `Predicate` guard that accepts arrays and functions as
* well as objects.
*
* **Details**
*
* Returns `true` for arrays and functions, and `false` for `null`.
*
* **Example** (Checking object keywords)
*
* ```ts import.meta.vitest
* import { Predicate } from "effect"
*
* Predicate.isObjectKeyword(() => 1) // => true
* Predicate.isObjectKeyword(null) // => false
* ```
*
* @see {@link isObject}
* @see {@link isObjectOrArray}
* @stability stable
* @category guards
* @since 4.0.0
*/
function isObjectKeyword(input) {
	return typeof input === "object" && input !== null || isFunction(input);
}
/**
* Checks whether a value has a given property key.
*
* **When to use**
*
* Use when you need a `Predicate` guard for property access on `unknown`
* values with a simple structural object check.
*
* **Details**
*
* Uses the `in` operator and `isObjectKeyword`. This does not check property
* value types.
*
* **Example** (Guarding object properties)
*
* ```ts import.meta.vitest
* import { Predicate } from "effect"
*
* const hasName = Predicate.hasProperty("name")
* const data: unknown = { name: "Ada" }
*
* if (hasName(data)) {
*   data.name // => "Ada"
* }
* ```
*
* @see {@link isTagged}
* @see {@link isObjectKeyword}
* @stability stable
* @category guards
* @since 2.0.0
*/
const hasProperty = /*#__PURE__*/ dual(2, (self, property) => isObjectKeyword(self) && property in self);
/**
* Checks whether a value has a `_tag` property equal to the given tag.
*
* **When to use**
*
* Use when you model tagged unions with a `_tag` field and want a quick
* `Predicate` guard for tagged values.
*
* **Details**
*
* Uses `hasProperty` and strict equality on `_tag`.
*
* **Example** (Guarding tagged values)
*
* ```ts import.meta.vitest
* import { Predicate } from "effect"
*
* const isOk = Predicate.isTagged("Ok")
*
* isOk({ _tag: "Ok", value: 1 }) // => true
* ```
*
* @see {@link hasProperty}
* @stability stable
* @category guards
* @since 2.0.0
*/
const isTagged = /*#__PURE__*/ dual(2, (self, tag) => hasProperty(self, "_tag") && self["_tag"] === tag);
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Hash.js
/**
* Computes Effect hash values and defines the interface for objects that want
* to provide their own hash implementation. Hashes are small numeric
* fingerprints used by Effect data structures to bucket values quickly; they
* are not cryptographic digests and they are not proof that two values are
* equal. The module also includes helpers for primitive, structure, array, and
* reference-based hashes, plus functions for combining and optimizing numeric
* hash values.
*
* @stability stable
* @since 2.0.0
*/
/**
* Defines the unique identifier used to identify objects that implement the Hash interface.
*
* **When to use**
*
* Use as the computed property key for the method that supplies a custom hash
* value on a `Hash` implementor.
*
* @see {@link Hash} for the interface implemented with this symbol
* @see {@link isHash} for checking whether a value implements `Hash`
* @see {@link hash} for computing hash values
*
* @stability stable
* @category symbols
* @since 2.0.0
*/
const symbol$1 = "~effect/Hash";
/**
* Computes a hash value for any given value.
*
* **When to use**
*
* Use to compute an Effect hash for primitives, collections, and hashable
* objects.
*
* **Details**
*
* This function can hash primitives (numbers, strings, booleans, etc.) as well as
* objects, arrays, and other complex data structures. It automatically handles
* different types and provides a consistent hash value for equivalent inputs.
*
* **Gotchas**
*
* Objects being hashed must be treated as immutable after their first hash
* computation. Hash results are cached, so mutating an object after hashing will
* lead to stale cached values and broken hash-based operations. For mutable
* objects, implement a custom `Hash` interface that hashes the object reference
* rather than its content.
*
* **Example** (Hashing different values)
*
* ```ts import.meta.vitest
* import { Hash } from "effect"
*
* Hash.hash(42) === Hash.hash(42) // => true
* Hash.hash("hello") === Hash.hash("hello") // => true
* Hash.hash([1, 2, 3]) === Hash.hash([1, 2, 3]) // => true
* ```
*
* @stability stable
* @category hashing
* @since 2.0.0
*/
const hash = (self) => {
	switch (typeof self) {
		case "number": return number$1(self);
		case "bigint": return string$1(self.toString(10));
		case "string": return string$1(self);
		case "function":
		case "object": if (self === null) break;
		else if (self instanceof Date) {
			if (Number.isNaN(self.getTime())) return string$1("Invalid Date");
			return string$1(self.toISOString());
		} else if (self instanceof RegExp) return string$1(self.toString());
		else {
			if (byReferenceInstances.has(self)) return random$1(self);
			const cached = hashCache.get(self);
			if (cached !== void 0) return cached;
			if (visitedObjects.has(self)) {
				addBackEdge();
				return string$1("[Circular]");
			}
			visitedObjects.add(self);
			const seen = backEdges;
			let h;
			try {
				if ("~effect/Hash" in self) h = self[symbol$1]();
				else if (typeof self === "function") h = random$1(self);
				else if (self instanceof DataView) h = array(viewBytes(self));
				else if (Array.isArray(self) || ArrayBuffer.isView(self)) h = array(self);
				else if (self instanceof Map) h = hashMap(self);
				else if (self instanceof Set) h = hashSet(self);
				else h = structure(self);
			} finally {
				visitedObjects.delete(self);
			}
			if (seen === backEdges) hashCache.set(self, h);
			return h;
		}
	}
	return optimize(mix(string$1(String(self))));
};
/**
* Generates a random hash value for an object and caches it.
*
* **When to use**
*
* Use to hash an object by reference identity instead of structural content.
*
* **Details**
*
* This function creates a random hash value for objects that don't have their own
* hash implementation. The hash value is cached using a WeakMap, so the same object
* will always return the same hash value during its lifetime.
*
* **Example** (Hashing objects by reference)
*
* ```ts import.meta.vitest
* import { Hash } from "effect"
*
* const obj1 = { a: 1 }
* const obj2 = { a: 1 }
*
* Hash.random(obj1) === Hash.random(obj1) // => true
*
* typeof Hash.random(obj2) // => "number"
* ```
*
* @stability stable
* @category hashing
* @since 2.0.0
*/
const random$1 = (self) => {
	if (!randomHashCache.has(self)) randomHashCache.set(self, optimize(Math.random() * 4294967296 | 0));
	return randomHashCache.get(self);
};
const mix = (h) => {
	h ^= h >>> 16;
	h = Math.imul(h, 2246822507);
	h ^= h >>> 13;
	h = Math.imul(h, 3266489909);
	return h ^ h >>> 16;
};
/**
* Combines two hash values into a single hash value.
*
* **When to use**
*
* Use to build a hash for a composite value by folding together hash values for
* its parts.
*
* **Details**
*
* Supports direct and pipeable usage. Argument order affects the result.
*
* **Example** (Combining hash values)
*
* ```ts import.meta.vitest
* import { Hash, pipe } from "effect"
*
* const hash1 = Hash.hash("hello")
* const hash2 = Hash.hash("world")
*
* const combined = Hash.combine(hash2)(hash1)
* combined === pipe(hash1, Hash.combine(hash2)) // => true
* ```
*
* @see {@link hash} for computing hash values from arbitrary inputs
* @see {@link structureKeys} for hashing selected object fields without manual combination
*
* @stability stable
* @category hashing
* @since 2.0.0
*/
const combine = /*#__PURE__*/ dual(2, (self, b) => mix(Math.imul(self, 2654435761) + Math.imul(b, 2246822507)));
/**
* Applies bit manipulation techniques to optimize a hash value.
*
* **When to use**
*
* Use to improve the bit distribution of a raw numeric hash value.
*
* **Details**
*
* This function takes a hash value and applies bitwise operations to improve
* the distribution of hash values, reducing the likelihood of collisions.
*
* **Example** (Optimizing a hash value)
*
* ```ts import.meta.vitest
* import { Hash } from "effect"
*
* Hash.optimize(1234567890) // => 160826066
* ```
*
* @stability stable
* @category hashing
* @since 2.0.0
*/
const optimize = (n) => n & 3221225471 | n >>> 1 & 1073741824;
const float64 = /*#__PURE__*/ new DataView(/*#__PURE__*/ new ArrayBuffer(8));
/**
* Computes a hash value for a number.
*
* **When to use**
*
* Use to hash a JavaScript number with Effect's numeric hash semantics.
*
* **Details**
*
* Int32 values hash to themselves. Other numbers hash from their IEEE-754 bits,
* with a canonical representation for `NaN`.
*
* **Example** (Hashing numbers)
*
* ```ts import.meta.vitest
* import { Hash } from "effect"
*
* Number.isInteger(Hash.number(42)) // => true
* Number.isInteger(Hash.number(3.14)) // => true
* Hash.number(NaN) === Hash.number(NaN) // => true
* Hash.number(Infinity) === Hash.number(Infinity) // => true
* Hash.number(100) === Hash.number(100) // => true
* ```
*
* @stability stable
* @category hashing
* @since 2.0.0
*/
const number$1 = (n) => {
	const h = n | 0;
	if (h === n) return optimize(h);
	float64.setFloat64(0, n !== n ? NaN : n);
	return optimize(combine(float64.getInt32(0), float64.getInt32(4)));
};
/**
* Computes a hash value for a string using the djb2 algorithm.
*
* **When to use**
*
* Use when you need a string field to contribute to a custom structural hash
* implementation.
*
* **Details**
*
* This function implements a variation of the djb2 hash algorithm, which is
* known for its good distribution properties and speed. It processes each
* character of the string to produce a consistent hash value.
*
* **Example** (Hashing strings)
*
* ```ts import.meta.vitest
* import { Hash } from "effect"
*
* Hash.string("hello") // => 181380007
* Hash.string("world") // => 164394279
* Hash.string("") // => 5381
* Hash.string("test") === Hash.string("test") // => true
* ```
*
* @stability stable
* @category hashing
* @since 2.0.0
*/
const string$1 = (str) => {
	let h = 5381, i = str.length;
	while (i) h = h * 33 ^ str.charCodeAt(--i);
	return optimize(h);
};
/**
* Computes a hash value for an object using only the specified keys.
*
* **When to use**
*
* Use to hash an object by a selected set of property keys.
*
* **Details**
*
* This function allows you to hash an object by considering only specific keys,
* which is useful when you want to create a hash based on a subset of an object's
* properties.
*
* **Example** (Hashing selected object keys)
*
* ```ts import.meta.vitest
* import { Hash } from "effect"
*
* const person = { name: "John", age: 30, city: "New York" }
*
* const hash1 = Hash.structureKeys(person, ["name", "age"])
* const hash2 = Hash.structureKeys(person, ["name", "city"])
*
* hash1 // => -731887653
* hash2 // => 148523102
*
* const person2 = { name: "John", age: 30, city: "Boston" }
* const hash3 = Hash.structureKeys(person2, ["name", "age"])
* hash1 === hash3 // => true
* ```
*
* @stability stable
* @category hashing
* @since 2.0.0
*/
const structureKeys = (o, keys) => {
	let h = 12289;
	for (const key of keys) h ^= combine(hash(key), hash(o[key]));
	return optimize(h);
};
/**
* Computes a structural hash for an object using Effect's object key collection.
*
* **When to use**
*
* Use to hash an object from all structural keys collected by Effect.
*
* **Details**
*
* The hash is based on the object's structural keys and their values, including
* symbol keys and relevant prototype keys for non-plain objects.
*
* **Example** (Hashing object structures)
*
* ```ts import.meta.vitest
* import { Hash } from "effect"
*
* const obj1 = { name: "John", age: 30 }
* const obj2 = { name: "Jane", age: 25 }
* const obj3 = { name: "John", age: 30 }
*
* Hash.structure(obj1) // => -731887653
* Hash.structure(obj2) // => -222100417
* Hash.structure(obj3) // => -731887653
* Hash.structure(obj1) === Hash.structure(obj3) // => true
* ```
*
* @stability stable
* @category hashing
* @since 2.0.0
*/
const structure = (o) => structureKeys(o, getAllObjectKeys(o));
const unordered = (seed, f) => (iter) => {
	let h = seed;
	for (const element of iter) h ^= f(element);
	return optimize(h);
};
/**
* Computes a hash value for an iterable by hashing all of its elements.
*
* **When to use**
*
* Use to hash the values yielded by an iterable with Effect hash semantics.
*
* **Details**
*
* Folds element hashes with {@link combine}, so order and length affect the
* result.
*
* **Gotchas**
*
* A hash is not an equality proof. Distinct inputs can still share a hash.
*
* **Example** (Hashing arrays)
*
* ```ts import.meta.vitest
* import { Hash } from "effect"
*
* const arr1 = [1, 2, 3]
* const arr2 = [1, 2, 3]
* const arr3 = [3, 2, 1]
*
* Hash.array(arr1) === Hash.array(arr2) // => true
* Hash.array(arr1) === Hash.array(arr3) // => false
* ```
*
* @see {@link hash} for the general-purpose hash dispatcher
*
* @stability stable
* @category hashing
* @since 2.0.0
*/
const array = (arr) => {
	let h = 6151;
	for (const element of arr) h = combine(h, hash(element));
	return optimize(h);
};
const hashMap = /*#__PURE__*/ unordered(/*#__PURE__*/ string$1("Map"), ([k, v]) => combine(hash(k), hash(v)));
const setSeed = /*#__PURE__*/ string$1("Set");
const hashSet = /*#__PURE__*/ unordered(setSeed, (element) => combine(setSeed, hash(element)));
const randomHashCache = /*#__PURE__*/ new WeakMap();
const hashCache = /*#__PURE__*/ new WeakMap();
const visitedObjects = /*#__PURE__*/ new WeakSet();
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Equal.js
/**
* Defines the unique string identifier for the `Equal` interface.
*
* **When to use**
*
* Use when you implement custom equality and need the computed property key for
* the equality method.
*
* **Details**
*
* This is a pure constant with no allocation or side effects.
*
* **Example** (Implementing Equal on a class)
*
* ```ts import.meta.vitest
* import { Equal, Hash } from "effect"
*
* class UserId implements Equal.Equal {
*   constructor(readonly id: string) {}
*
*   [Equal.symbol](that: Equal.Equal): boolean {
*     return that instanceof UserId && this.id === that.id
*   }
*
*   [Hash.symbol](): number {
*     return Hash.string(this.id)
*   }
* }
*
* Equal.equals(new UserId("1"), new UserId("1")) // => true
* Equal.equals(new UserId("1"), new UserId("2")) // => false
* ```
*
* @see {@link Equal} — the interface that uses this symbol
* @see {@link isEqual} — type guard for `Equal` implementors
* @stability stable
* @category symbols
* @since 2.0.0
*/
const symbol = "~effect/Equal";
function equals$1() {
	if (arguments.length === 1) return (self) => compareBoth(self, arguments[0]);
	return compareBoth(arguments[0], arguments[1]);
}
function compareBoth(self, that) {
	if (self === that) return true;
	if (self == null || that == null) return false;
	const selfType = typeof self;
	if (selfType !== typeof that) return false;
	if (selfType === "number" && self !== self && that !== that) return true;
	if (selfType !== "object" && selfType !== "function") return false;
	if (byReferenceInstances.has(self) || byReferenceInstances.has(that)) return false;
	return compareObjects(self, that);
}
function compareObjects(self, that) {
	const depth = pathLeft.length;
	for (let i = depth; i-- > 0;) if (pathLeft[i] === self && pathRight[i] === that) return true;
	if (depth) return compareOnPath(self, that);
	let known = results.get(self);
	if (!known) results.set(self, known = /* @__PURE__ */ new WeakMap());
	let result = known.get(that);
	if (result === void 0) known.set(that, result = compareOnPath(self, that));
	return result;
}
function compareOnPath(self, that) {
	pathLeft.push(self);
	pathRight.push(that);
	try {
		return compareStructure(self, that);
	} finally {
		pathLeft.pop();
		pathRight.pop();
	}
}
const pathLeft = [];
const pathRight = [];
const results = /*#__PURE__*/ new WeakMap();
function compareStructure(self, that) {
	if (hash(self) !== hash(that)) return false;
	else if (self instanceof Date) {
		if (!(that instanceof Date)) return false;
		const selfTime = self.getTime();
		const thatTime = that.getTime();
		return selfTime === thatTime || Number.isNaN(selfTime) && Number.isNaN(thatTime);
	} else if (self instanceof RegExp) return that instanceof RegExp && self.toString() === that.toString();
	const bothEquals = isEqual(self);
	if (bothEquals !== isEqual(that) || typeof self === "function" && !bothEquals) return false;
	else if (bothEquals) return self[symbol](that);
	else if (Array.isArray(self)) {
		if (!Array.isArray(that) || self.length !== that.length) return false;
		return compareArrays(self, that);
	} else if (ArrayBuffer.isView(self)) {
		const selfIsDataView = self instanceof DataView;
		if (!ArrayBuffer.isView(that) || self.byteLength !== that.byteLength || selfIsDataView !== that instanceof DataView) return false;
		if (selfIsDataView) return compareTypedArrays(viewBytes(self), viewBytes(that));
		return compareTypedArrays(self, that);
	} else if (self instanceof Map) {
		if (!(that instanceof Map) || self.size !== that.size) return false;
		return compareHashed(self, that, entryHash$1, equalEntries);
	} else if (self instanceof Set) {
		if (!(that instanceof Set) || self.size !== that.size) return false;
		return compareHashed(self, that, hash, compareBoth);
	}
	return compareRecords(self, that);
}
function compareArrays(self, that) {
	for (let i = 0; i < self.length; i++) if (!compareBoth(self[i], that[i])) return false;
	return true;
}
function compareTypedArrays(self, that) {
	if (self.length !== that.length) return false;
	for (let i = 0; i < self.length; i++) if (self[i] !== that[i]) return false;
	return true;
}
function compareRecords(self, that) {
	const selfKeys = getAllObjectKeys(self);
	const thatKeys = getAllObjectKeys(that);
	if (selfKeys.size !== thatKeys.size) return false;
	for (const key of selfKeys) if (!thatKeys.has(key) || !compareBoth(self[key], that[key])) return false;
	return true;
}
function compareHashed(self, that, hashOf, equivalent) {
	const groups = /* @__PURE__ */ new Map();
	let remaining = 0;
	for (const item of that) {
		const h = hashOf(item);
		const group = groups.get(h);
		if (group) group.push(item);
		else groups.set(h, [item]);
		remaining++;
	}
	outer: for (const item of self) {
		const group = groups.get(hashOf(item));
		if (group) {
			for (let i = 0; i < group.length; i++) if (equivalent(item, group[i])) {
				group[i] = group[group.length - 1];
				group.pop();
				remaining--;
				continue outer;
			}
		}
		return false;
	}
	return remaining === 0;
}
const entryHash$1 = (entry) => hash(entry[0]);
const equalEntries = (self, that) => compareBoth(self[0], that[0]) && compareBoth(self[1], that[1]);
/**
* Checks whether a value implements the {@link Equal} interface.
*
* **When to use**
*
* Use when you need generic utility code to distinguish `Equal` implementors
* from plain values before calling `[Equal.symbol]` directly.
*
* **Details**
*
* - Pure function, no side effects.
* - Returns `true` if and only if `u` has a property keyed by
*   {@link symbol}.
* - Acts as a TypeScript type guard, narrowing the input to {@link Equal}.
*
* **Example** (Checking Equal values)
*
* ```ts import.meta.vitest
* import { Equal, Hash } from "effect"
*
* class Token implements Equal.Equal {
*   constructor(readonly value: string) {}
*   [Equal.symbol](that: Equal.Equal): boolean {
*     return that instanceof Token && this.value === that.value
*   }
*   [Hash.symbol](): number {
*     return Hash.string(this.value)
*   }
* }
*
* Equal.isEqual(new Token("abc")) // => true
* Equal.isEqual({ x: 1 }) // => false
* Equal.isEqual(42) // => false
* ```
*
* @see {@link Equal} — the interface being checked
* @see {@link symbol} — the property key that signals `Equal` support
* @stability stable
* @category guards
* @since 2.0.0
*/
const isEqual = (u) => hasProperty(u, symbol);
/**
* Wraps {@link equals} as an `Equivalence<A>`.
*
* **When to use**
*
* Use when you want to pass `Equal.equals` to APIs that require an
* `Equivalence`.
*
* **Details**
*
* - Returns a function `(a: A, b: A) => boolean` that delegates to
*   {@link equals}.
* - Pure; allocates a thin wrapper on each call.
*
* **Example** (Deduplicating with Equal semantics)
*
* ```ts import.meta.vitest
* import { Array, Equal } from "effect"
*
* Array.dedupeWith([1, 2, 2, 3, 1], Equal.asEquivalence<number>()) // => [1, 2, 3]
* ```
*
* @see {@link equals} — the underlying comparison function
* @stability stable
* @category instances
* @since 4.0.0
*/
const asEquivalence = () => equals$1;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Redactable.js
/**
* Defines the symbol used to identify objects that implement the {@link Redactable}
* protocol.
*
* **When to use**
*
* Use as the property key when implementing the `Redactable` protocol.
*
* **Details**
*
* Add a method under this key to make an object redactable. The method receives
* the current `Context` and must return the replacement value. The symbol is
* registered globally via `Symbol.for("~effect/Redactable")`, so it is
* identical across multiple copies of the library at runtime.
*
* **Example** (Masking an API key)
*
* ```ts import.meta.vitest
* import { Context, Redactable } from "effect"
*
* class ApiKey {
*   constructor(readonly raw: string) {}
*
*   [Redactable.symbolRedactable](_ctx: Context.Context<never>) {
*     return this.raw.slice(0, 4) + "..."
*   }
* }
*
* Redactable.redact(new ApiKey("secret-key")) // => "secr..."
* ```
*
* @see {@link Redactable} for the interface this symbol belongs to
* @see {@link isRedactable} to check whether a value has this symbol
* @stability stable
* @category symbols
* @since 3.10.0
*/
const symbolRedactable = /*#__PURE__*/ Symbol.for("~effect/Redactable");
/**
* Type guard that checks whether a value implements the {@link Redactable}
* interface.
*
* **When to use**
*
* Use to narrow an unknown value before calling redaction-specific helpers.
*
* @see {@link Redactable} for the interface being checked
* @see {@link redact} to apply redaction if the value is redactable
* @stability stable
* @category guards
* @since 3.10.0
*/
const isRedactable = (u) => hasProperty(u, symbolRedactable);
/**
* Returns a redacted value if it implements {@link Redactable}, otherwise returns it
* unchanged.
*
* **When to use**
*
* Use as the general-purpose entry point for redaction when the input may
* or may not implement the redaction protocol.
*
* **Details**
*
* This function calls {@link isRedactable} and, when it returns `true`,
* delegates to {@link getRedacted}.
*
* **Gotchas**
*
* Redaction is not recursive. Nested redactable values inside the returned
* object are not automatically redacted.
*
* @see {@link isRedactable} to check before redacting
* @see {@link getRedacted} for the lower-level variant for known redactables
* @stability stable
* @category destructors
* @since 3.10.0
*/
function redact(u) {
	if (isRedactable(u)) return getRedacted(u);
	return u;
}
/**
* Returns the result of calling `[symbolRedactable]` on a value that is
* already known to be {@link Redactable}.
*
* **When to use**
*
* Use when you need to read the redacted representation from a value already
* verified as `Redactable`.
*
* **Details**
*
* This function reads the current fiber's `Context` from the global fiber
* reference and passes it to the redaction method.
*
* **Gotchas**
*
* If no fiber is active, an empty `Context` is passed to the redaction method.
*
* @see {@link redact} for the higher-level variant that handles non-redactable values
* @see {@link isRedactable} for the type guard to verify before calling this
* @stability stable
* @category destructors
* @since 4.0.0
*/
function getRedacted(redactable) {
	return redactable[symbolRedactable](globalThis["~effect/Fiber/currentFiber"]?.context ?? emptyContext$1);
}
/** @internal */
const currentFiberTypeId = "~effect/Fiber/currentFiber";
const emptyMap = /*#__PURE__*/ new Map();
const emptyContext$1 = {
	"~effect/Context": {},
	base: emptyMap,
	depth: 0,
	mapUnsafe: emptyMap,
	pipe() {
		return pipeArguments(this, arguments);
	}
};
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Formatter.js
/**
* Formats JavaScript values into readable strings.
*
* `format` is intended for logs, diagnostics, and error messages. It handles
* primitives, objects, arrays, dates, regular expressions, maps, sets, class
* instances, errors, circular references, and redactable values. `formatJson`
* wraps JSON formatting with redaction and circular-reference handling, and the
* module also includes helpers for property keys, paths, and dates.
*
* @stability stable
* @since 4.0.0
*/
/**
* Converts any JavaScript value into a human-readable string.
*
* **When to use**
*
* Use when you need to format arbitrary JavaScript values for debugging,
* logging, or error messages.
*
* **Details**
*
* - Output is **not** valid JSON; use {@link formatJson} when you need
*   parseable JSON.
* - Handles `BigInt`, `Symbol`, `Set`, `Map`, `Date`, `RegExp`, and class
*   instances that `JSON.stringify` cannot represent.
* - Circular references are shown as `"[Circular]"` instead of throwing.
* - Failures while inspecting a value are rendered as diagnostic placeholders instead of throwing.
* - Primitives: stringified naturally (`null`, `undefined`, `123`, `true`).
*   Strings are JSON-quoted.
* - Objects with a custom `toString` (not `Object.prototype.toString`):
*   `toString()` is called unless `ignoreToString` is `true`.
* - Errors with a `cause`: formatted as `"<message> (cause: <cause>)"`.
* - Iterables (`Set`, `Map`, etc.): formatted as
*   `ClassName([...elements])`.
* - Class instances: wrapped as `ClassName({...})`.
* - `Redactable` values are automatically redacted.
* - Arrays/objects with 0–1 entries are inline; larger ones are
*   pretty-printed when `space` is set.
* - `space` — indentation unit (number of spaces, or a string like
*   `"\t"`). Defaults to `0` (compact).
* - `ignoreToString` — skip calling `toString()`. Defaults to `false`.
*
* **Example** (Formatting compact output)
*
* ```ts import.meta.vitest
* import { Formatter } from "effect"
*
* Formatter.format({ a: 1, b: [2, 3] }) // => "{\"a\":1,\"b\":[2,3]}"
* ```
*
* **Example** (Pretty-printed output)
*
* ```ts import.meta.vitest
* import { Formatter } from "effect"
*
* const output = Formatter.format({ a: 1, b: [2, 3] }, { space: 2 })
* output // => "{\n  \"a\": 1,\n  \"b\": [\n    2,\n    3\n  ]\n}"
* ```
*
* **Example** (Handling circular references)
*
* ```ts import.meta.vitest
* import { Formatter } from "effect"
*
* const obj: any = { name: "loop" }
* obj.self = obj
* Formatter.format(obj) // => "{\"name\":\"loop\",\"self\":[Circular]}"
* ```
*
* @see {@link formatJson}
* @see {@link Formatter}
* @stability stable
* @category formatting
* @since 2.0.0
*/
function format$1(input, options) {
	const space = options?.space ?? 0;
	const ancestors = /* @__PURE__ */ new WeakSet();
	const gap = !space ? "" : typeof space === "number" ? " ".repeat(space) : space;
	const ind = (d) => gap.repeat(d);
	const wrap = (v, body) => {
		const ctor = v?.constructor;
		return ctor && ctor !== Object.prototype.constructor && ctor.name ? `${ctor.name}(${body})` : body;
	};
	const ownKeys = (o) => {
		try {
			return Reflect.ownKeys(o);
		} catch {
			return ["[ownKeys threw]"];
		}
	};
	function recur(v, d = 0) {
		try {
			return recurUnsafe(v, d);
		} catch {
			if (typeof v === "object" && v !== null || typeof v === "function") ancestors.delete(v);
			return "[inspection threw]";
		}
	}
	function recurUnsafe(v, d = 0) {
		if (typeof v === "string") return JSON.stringify(v);
		if (typeof v === "number" || v == null || typeof v === "boolean" || typeof v === "symbol") return String(v);
		if (typeof v === "bigint") return String(v) + "n";
		if (typeof v === "object" || typeof v === "function") {
			if (ancestors.has(v)) return CIRCULAR;
			ancestors.add(v);
			let output;
			if (symbolRedactable in v) output = recur(getRedacted(v), d);
			else if (Array.isArray(v)) output = !gap || v.length <= 1 ? `[${v.map((x) => recur(x, d)).join(",")}]` : `[\n${ind(d + 1)}${v.map((x) => recur(x, d + 1)).join(",\n" + ind(d + 1))}\n${ind(d)}]`;
			else if (v instanceof Date) output = formatDate(v);
			else if (!options?.ignoreToString && hasProperty(v, "toString") && typeof v["toString"] === "function" && v["toString"] !== Object.prototype.toString && v["toString"] !== Array.prototype.toString) {
				const s = safeToString(v);
				output = v instanceof Error && v.cause !== void 0 ? `${s} (cause: ${recur(v.cause, d)})` : s;
			} else if (Symbol.iterator in v) output = `${v.constructor.name}(${recur(Array.from(v), d)})`;
			else {
				const keys = ownKeys(v);
				if (!gap || keys.length <= 1) {
					const body = `{${keys.map((k) => `${formatPropertyKey(k)}:${recur(safeGet(v, k), d)}`).join(",")}}`;
					output = wrap(v, body);
				} else {
					const body = `{\n${keys.map((k) => `${ind(d + 1)}${formatPropertyKey(k)}: ${recur(safeGet(v, k), d + 1)}`).join(",\n")}\n${ind(d)}}`;
					output = wrap(v, body);
				}
			}
			ancestors.delete(v);
			return output;
		}
		return String(v);
	}
	return recur(input, 0);
}
const CIRCULAR = "[Circular]";
/**
* @internal
*/
function formatPropertyKey(name) {
	return typeof name === "string" ? JSON.stringify(name) : String(name);
}
/**
* Formats an array of property keys as a bracket-notation path string.
*
* @internal
*/
function formatPath(path) {
	return path.map((key) => `[${formatPropertyKey(key)}]`).join("");
}
/**
* Formats a `Date` as an ISO 8601 string, returning `"Invalid Date"` for
* invalid dates instead of throwing.
*
* @internal
*/
function formatDate(date) {
	try {
		return date.toISOString();
	} catch {
		return "Invalid Date";
	}
}
function safeToString(input) {
	try {
		const s = input.toString();
		return typeof s === "string" ? s : String(s);
	} catch {
		return "[toString threw]";
	}
}
function safeGet(input, key) {
	try {
		return input[key];
	} catch {
		return "[property access threw]";
	}
}
/**
* Stringifies a value to JSON safely, silently dropping circular references.
*
* **When to use**
*
* Use when you need valid JSON output, unlike `format`, and the input may
* contain circular references that should be silently omitted rather than
* throwing a `TypeError`.
*
* **Details**
*
* Uses `JSON.stringify` internally with a replacer that tracks the current
* object ancestry. Circular references are replaced with `undefined`, which
* omits them from object output. `Redactable` values are automatically redacted
* before serialization. `BigInt` values are stringified with an `n` suffix.
* `Error` instances without a `toJSON` property include their enumerable
* properties plus `name` and `message`. Errors with `toJSON` keep their custom
* representation. Other values follow standard `JSON.stringify` behavior. The
* `space` parameter controls indentation and defaults to `0`.
*
* **Gotchas**
*
* When the root input is `undefined`, a symbol, or a function, `formatJson`
* returns `"null"` instead of the `undefined` returned by `JSON.stringify`.
* Nested values retain standard `JSON.stringify` behavior.
*
* **Example** (Formatting compact JSON)
*
* ```ts import.meta.vitest
* import { Formatter } from "effect"
*
* Formatter.formatJson({ name: "Alice", age: 30 }) // => "{\"name\":\"Alice\",\"age\":30}"
* ```
*
* **Example** (Handling circular references)
*
* ```ts import.meta.vitest
* import { Formatter } from "effect"
*
* const obj: any = { name: "test" }
* obj.self = obj
* Formatter.formatJson(obj) // => "{\"name\":\"test\"}"
* ```
*
* **Example** (Pretty-printed JSON)
*
* ```ts import.meta.vitest
* import { Formatter } from "effect"
*
* const output = Formatter.formatJson({ name: "Alice", age: 30 }, { space: 2 })
* output // => "{\n  \"name\": \"Alice\",\n  \"age\": 30\n}"
* ```
*
* @see {@link format}
* @see {@link Formatter}
* @stability stable
* @category serialization
* @since 4.0.0
*/
function formatJson(input, options) {
	const ancestors = [];
	return JSON.stringify(input, function(key, value) {
		const original = Object.getOwnPropertyDescriptor(this, key)?.value;
		const redacted = hasProperty(original, symbolRedactable) ? redact(original) : redact(value);
		if (typeof redacted === "bigint") return format$1(redacted);
		if (typeof redacted !== "object" || redacted === null) return redacted;
		const current = redacted instanceof Error && !hasProperty(redacted, "toJSON") ? {
			...redacted,
			name: redacted.name,
			message: redacted.message
		} : redacted;
		while (ancestors.length > 0 && ancestors[ancestors.length - 1] !== this) ancestors.pop();
		if (ancestors.includes(redacted)) return;
		ancestors.push(redacted);
		if (current !== redacted) ancestors.push(current);
		if (!hasGetter(current) || isJsonPrimitiveWrapper(current)) return current;
		const serialized = new Proxy(current, { get(target, key) {
			const value = Reflect.get(target, key, target);
			return Object.getOwnPropertyDescriptor(target, key)?.get !== void 0 ? redact(value) : value;
		} });
		ancestors.push(serialized);
		return serialized;
	}, options?.space) ?? "null";
}
function hasGetter(object) {
	for (const key of Object.getOwnPropertyNames(object)) if (Object.getOwnPropertyDescriptor(object, key)?.get !== void 0) return true;
	return false;
}
function isJsonPrimitiveWrapper(object) {
	for (const valueOf of [
		Number.prototype.valueOf,
		Boolean.prototype.valueOf,
		String.prototype.valueOf
	]) try {
		Reflect.apply(valueOf, object, []);
		return true;
	} catch {}
	return false;
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Inspectable.js
/**
* Controls how values appear in logs and debugging output.
*
* Effect data types use `Inspectable` to provide stable string, JSON, and
* Node.js inspection output. This keeps custom values readable in logs, REPLs,
* test failures, and diagnostics. This module defines the Node inspect symbol,
* the `Inspectable` interface, safe conversion helpers, and shared prototype or
* class implementations for custom values.
*
* @stability stable
* @since 2.0.0
*/
/**
* Defines the symbol used by Node.js for custom object inspection.
*
* **When to use**
*
* Use to implement Node.js custom inspection for a value.
*
* **Details**
*
* This symbol is recognized by Node.js's `util.inspect()` function and the REPL
* for custom object representation. When an object has a method with this symbol,
* it will be called to determine how the object should be displayed.
*
* **Example** (Defining custom Node inspection)
*
* ```ts import.meta.vitest
* import { Inspectable } from "effect"
*
* class CustomObject {
*   constructor(private value: string) {}
*
*   [Inspectable.NodeInspectSymbol]() {
*     return `CustomObject(${this.value})`
*   }
* }
*
* const obj = new CustomObject("hello")
* obj[Inspectable.NodeInspectSymbol]() // => "CustomObject(hello)"
* ```
*
* @stability stable
* @category symbols
* @since 2.0.0
*/
const NodeInspectSymbol = /*#__PURE__*/ Symbol.for("nodejs.util.inspect.custom");
/**
* Converts a value to its structured inspection representation.
*
* **When to use**
*
* Use when you need the structured representation of an inspectable value
* without risking unhandled errors.
*
* **Details**
*
* This function applies redaction before extracting data from objects that
* implement `toJSON`, recursively processes arrays, and handles errors
* gracefully. Plain objects are returned unchanged, so the result is not
* guaranteed to be accepted by `JSON.stringify`; it may still contain values
* such as `BigInt`, functions, or circular references.
*
* @see {@link toStringUnknown} for converting unknown values to strings
*
* @stability stable
* @category converting
* @since 4.0.0
*/
const toJson = (input) => {
	try {
		input = redact(input);
		if (hasProperty(input, "toJSON") && isFunction(input["toJSON"]) && input["toJSON"].length === 0) return input.toJSON();
		else if (Array.isArray(input)) return input.map(toJson);
		return input;
	} catch {
		return "[toJSON threw]";
	}
};
/**
* Converts an unknown value to a string for diagnostics.
*
* **When to use**
*
* Use to produce a diagnostic string from a value whose runtime type is unknown.
*
* **Details**
*
* Strings are returned unchanged. Objects are formatted as JSON using the
* provided whitespace setting when possible, and values that cannot be
* formatted are converted with `String`.
*
* @stability stable
* @category converting
* @since 2.0.0
*/
const toStringUnknown = (u, whitespace = 2) => {
	if (typeof u === "string") return u;
	try {
		return typeof u === "object" ? formatJson(u, { space: whitespace }) : format$1(u, { space: whitespace });
	} catch {
		return String(u);
	}
};
/**
* A base prototype object that implements the {@link Inspectable} interface.
*
* **When to use**
*
* Use as a prototype for plain objects that should share standard inspectable behavior.
*
* **Details**
*
* This object provides default implementations for the {@link Inspectable} methods.
* It can be used as a prototype for objects that want to be inspectable,
* or as a mixin to add inspection capabilities to existing objects.
*
* **Example** (Using the base inspectable prototype)
*
* ```ts import.meta.vitest
* import { Inspectable } from "effect"
*
* // Use as prototype
* const myObject = Object.create(Inspectable.BaseProto)
* myObject.name = "example"
* myObject.value = 42
*
* myObject.toString() // => "\"[toJSON threw]\""
*
* // Or extend in a constructor
* function MyClass(this: any, name: string) {
*   this.name = name
* }
* MyClass.prototype = Object.create(Inspectable.BaseProto)
* MyClass.prototype.constructor = MyClass
* ```
*
* @stability stable
* @category prototypes
* @since 2.0.0
*/
const BaseProto = {
	toJSON() {
		return toJson(this);
	},
	[NodeInspectSymbol]() {
		return this.toJSON();
	},
	toString() {
		return format$1(this.toJSON());
	}
};
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/stackTraceLimit.js
/**
* Check if `Error.stackTraceLimit` is writable.
* Returns `false` if the property is frozen, non-writable, or `Error` is non-extensible.
*
* @internal
*/
const isStackTraceLimitWritable = () => {
	const desc = Object.getOwnPropertyDescriptor(Error, "stackTraceLimit");
	if (desc === void 0) return Object.isExtensible(Error);
	return Object.hasOwn(desc, "writable") ? desc.writable === true : desc.set !== void 0;
};
const canWriteStackTraceLimit = /*#__PURE__*/ isStackTraceLimitWritable();
/**
* Get the current `Error.stackTraceLimit` value.
* Returns `undefined` if the property doesn't exist.
*
* @internal
*/
const getStackTraceLimit = () => Error.stackTraceLimit;
/**
* Safely set `Error.stackTraceLimit` if possible, otherwise no-op.
*
* Accepts `undefined` so a value read via {@link getStackTraceLimit} can be
* restored faithfully.
*
* @internal
*/
const setStackTraceLimit = (value) => {
	if (canWriteStackTraceLimit) Error.stackTraceLimit = value;
};
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Utils.js
/**
* Yields its wrapped value exactly once, then completes with the value sent
* back in.
*
* **When to use**
*
* Use to implement `[Symbol.iterator]()` on Effect-like types so they can be
* `yield*`-ed inside generator functions, such as `Effect.gen` and
* `Option.gen`.
*
* **Details**
*
* The first call to `next()` returns a fresh `{ value: self, done: false }`.
* Every subsequent call returns `{ value: a, done: true }` where `a` is the
* argument passed to `next()`. To keep `yield*` cheap, the completion result
* is the iterator itself rather than a new object, so only the iterator and
* the single yielded result are allocated per `yield*`.
*
* **Example** (Yielding a wrapped value in a generator)
*
* ```ts import.meta.vitest
* import { Utils } from "effect"
*
* const gen = new Utils.SingleShotGen<string, number>("hello")
*
* gen.next(0).value // => "hello"
*
* gen.next(42).value // => 42
* ```
*
* @see {@link Gen} for the type-level signature that relies on `SingleShotGen`
* @stability stable
* @category constructors
* @since 2.0.0
*/
var SingleShotGen = class {
	constructor(self) {
		this.value = self;
		this.done = false;
	}
	/**
	* Yields the stored value once, then completes with the value sent back in.
	*
	* **When to use**
	*
	* Use to advance a `SingleShotGen` through its single yield and completion
	* step.
	*
	* @since 2.0.0
	*/
	next(a) {
		if (this.done) {
			this.value = a;
			return this;
		}
		this.done = true;
		return {
			value: this.value,
			done: false
		};
	}
};
const pickInternalCall = () => {
	const InternalTypeId = "~effect/Utils/internal";
	const standard = { [InternalTypeId]: (body) => {
		return body();
	} };
	const forced = { [InternalTypeId]: (body) => {
		try {
			return body();
		} finally {}
	} };
	return getStackTraceLimit() !== 0 && standard[InternalTypeId](() => (/* @__PURE__ */ new Error()).stack)?.includes(InternalTypeId) === true ? standard[InternalTypeId] : forced[InternalTypeId];
};
/** @internal */
const internalCall = /*#__PURE__*/ pickInternalCall();
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/record.js
/** @internal */
function assignProperty(self, key, value) {
	if (key === "__proto__") Object.defineProperty(self, key, {
		value,
		writable: true,
		enumerable: true,
		configurable: true
	});
	else self[key] = value;
}
/** @internal */
function assignProperties(self, source) {
	for (const key of Reflect.ownKeys(source)) if (Object.prototype.propertyIsEnumerable.call(source, key)) assignProperty(self, key, source[key]);
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/core.js
/** @internal */
const EffectTypeId = `~effect/Effect`;
/** @internal */
const ExitTypeId = `~effect/Exit`;
const effectVariance = {
	_A: identity,
	_E: identity,
	_R: identity
};
/** @internal */
const identifier = `${EffectTypeId}/identifier`;
/** @internal */
const args = `${EffectTypeId}/args`;
/** @internal */
const evaluate = `${EffectTypeId}/evaluate`;
/** @internal */
const contA = `${EffectTypeId}/successCont`;
/** @internal */
const contE = `${EffectTypeId}/failureCont`;
/** @internal */
const contAll = `${EffectTypeId}/ensureCont`;
/** @internal */
const Yield = /*#__PURE__*/ Symbol.for("effect/Effect/Yield");
/** @internal */
const PipeInspectableProto = {
	pipe() {
		return pipeArguments(this, arguments);
	},
	toJSON() {
		return { ...this };
	},
	toString() {
		return format$1(this.toJSON(), {
			ignoreToString: true,
			space: 2
		});
	},
	[NodeInspectSymbol]() {
		return this.toJSON();
	}
};
/** @internal */
const EffectProto = {
	[EffectTypeId]: effectVariance,
	...PipeInspectableProto,
	[Symbol.iterator]() {
		return new SingleShotGen(this);
	},
	toJSON() {
		return {
			_id: "Effect",
			op: this[identifier],
			...args in this ? { args: this[args] } : void 0
		};
	}
};
/** @internal */
const isEffect$1 = (u) => hasProperty(u, EffectTypeId);
/** @internal */
const isExit = (u) => hasProperty(u, ExitTypeId);
/** @internal */
const CauseTypeId = "~effect/Cause";
/** @internal */
const CauseReasonTypeId = "~effect/Cause/Reason";
/** @internal */
const isCause = (self) => hasProperty(self, CauseTypeId);
/** @internal */
var CauseImpl = class {
	constructor(failures) {
		this[CauseTypeId] = CauseTypeId;
		this.reasons = failures;
	}
	pipe() {
		return pipeArguments(this, arguments);
	}
	toJSON() {
		return {
			_id: "Cause",
			failures: this.reasons.map((f) => f.toJSON())
		};
	}
	toString() {
		return `Cause(${format$1(this.reasons)})`;
	}
	[NodeInspectSymbol]() {
		return this.toJSON();
	}
	[symbol](that) {
		return isCause(that) && this.reasons.length === that.reasons.length && this.reasons.every((e, i) => equals$1(e, that.reasons[i]));
	}
	[symbol$1]() {
		return array(this.reasons);
	}
};
const annotationsMap = /*#__PURE__*/ new WeakMap();
/** @internal */
var ReasonBase = class {
	[CauseReasonTypeId];
	annotations;
	_tag;
	constructor(_tag, annotations, originalError) {
		this[CauseReasonTypeId] = CauseReasonTypeId;
		this._tag = _tag;
		if (annotations !== constEmptyAnnotations && typeof originalError === "object" && originalError !== null && annotations.size > 0) {
			const prevAnnotations = annotationsMap.get(originalError);
			if (prevAnnotations) annotations = new Map([...prevAnnotations, ...annotations]);
			annotationsMap.set(originalError, annotations);
		}
		this.annotations = annotations;
	}
	annotate(annotations, options) {
		if (annotations.mapUnsafe.size === 0) return this;
		const newAnnotations = new Map(this.annotations);
		annotations.mapUnsafe.forEach((value, key) => {
			if (options?.overwrite !== true && newAnnotations.has(key)) return;
			newAnnotations.set(key, value);
		});
		const self = Object.assign(Object.create(Object.getPrototypeOf(this)), this);
		self.annotations = newAnnotations;
		return self;
	}
	pipe() {
		return pipeArguments(this, arguments);
	}
	toString() {
		return format$1(this);
	}
	[NodeInspectSymbol]() {
		return this.toString();
	}
};
/** @internal */
const constEmptyAnnotations = /*#__PURE__*/ new Map();
/** @internal */
var Fail = class extends ReasonBase {
	constructor(error, annotations = constEmptyAnnotations) {
		super("Fail", annotations, error);
		this.error = error;
	}
	toString() {
		return `Fail(${format$1(this.error)})`;
	}
	toJSON() {
		return {
			_tag: "Fail",
			error: this.error
		};
	}
	[symbol](that) {
		return isFailReason$1(that) && equals$1(this.error, that.error) && equals$1(this.annotations, that.annotations);
	}
	[symbol$1]() {
		return combine(string$1(this._tag))(combine(hash(this.error))(hash(this.annotations)));
	}
};
/** @internal */
const causeFromReasons = (reasons) => new CauseImpl(reasons);
const dedupeReasons = (self, that) => {
	const buckets = /* @__PURE__ */ new Map();
	const out = [];
	for (const reason of self.concat(that)) {
		const hash$7 = hash(reason);
		const bucket = buckets.get(hash$7);
		if (bucket === void 0) buckets.set(hash$7, [reason]);
		else if (bucket.some((previous) => equals$1(previous, reason))) continue;
		else bucket.push(reason);
		out.push(reason);
	}
	return out;
};
/** @internal */
const causeCombine = /*#__PURE__*/ dual(2, (self, that) => {
	if (self.reasons.length === 0) return that;
	else if (that.reasons.length === 0) return self;
	const newCause = new CauseImpl(dedupeReasons(self.reasons, that.reasons));
	return equals$1(self, newCause) ? self : newCause;
});
/** @internal */
const causeEmpty = /*#__PURE__*/ new CauseImpl([]);
/** @internal */
const causeFail = (error) => new CauseImpl([new Fail(error)]);
/** @internal */
var Die = class extends ReasonBase {
	constructor(defect, annotations = constEmptyAnnotations) {
		super("Die", annotations, defect);
		this.defect = defect;
	}
	toString() {
		return `Die(${format$1(this.defect)})`;
	}
	toJSON() {
		return {
			_tag: "Die",
			defect: this.defect
		};
	}
	[symbol](that) {
		return isDieReason$1(that) && equals$1(this.defect, that.defect) && equals$1(this.annotations, that.annotations);
	}
	[symbol$1]() {
		return combine(string$1(this._tag))(combine(hash(this.defect))(hash(this.annotations)));
	}
};
/** @internal */
const causeDie = (defect) => new CauseImpl([new Die(defect)]);
/** @internal */
const causeAnnotate = /*#__PURE__*/ dual((args) => isCause(args[0]), (self, annotations, options) => {
	if (annotations.mapUnsafe.size === 0) return self;
	return new CauseImpl(self.reasons.map((f) => f.annotate(annotations, options)));
});
/** @internal */
const isFailReason$1 = (self) => self._tag === "Fail";
/** @internal */
const isDieReason$1 = (self) => self._tag === "Die";
/** @internal */
const isInterruptReason = (self) => self._tag === "Interrupt";
function defaultEvaluate(_fiber) {
	return exitDie(`Effect.evaluate: Not implemented`);
}
/** @internal */
const makePrimitiveProto = (options) => ({
	...EffectProto,
	[identifier]: options.op,
	[evaluate]: options[evaluate] ?? defaultEvaluate,
	[contA]: options[contA],
	[contE]: options[contE],
	[contAll]: options[contAll]
});
/** @internal */
const makePrimitive = (options) => {
	const Proto = makePrimitiveProto(options);
	const PrimitiveImpl = function(value) {
		this[args] = value;
	};
	PrimitiveImpl.prototype = Proto;
	return function(value) {
		return new PrimitiveImpl(value);
	};
};
/** @internal */
const makeExit = (options) => {
	const Proto = {
		[ExitTypeId]: ExitTypeId,
		_tag: options.op,
		get [options.prop]() {
			return this[args];
		},
		...makePrimitiveProto(options),
		toString() {
			return `${options.op}(${format$1(this[args])})`;
		},
		toJSON() {
			return {
				_id: "Exit",
				_tag: options.op,
				[options.prop]: this[args]
			};
		},
		[symbol](that) {
			return isExit(that) && that._tag === this._tag && equals$1(this[args], that[args]);
		},
		[symbol$1]() {
			return combine(string$1(options.op), hash(this[args]));
		}
	};
	const ExitPrimitive = function(value) {
		this[args] = value;
	};
	ExitPrimitive.prototype = Proto;
	return function(value) {
		return new ExitPrimitive(value);
	};
};
/** @internal */
const exitSucceed = /*#__PURE__*/ makeExit({
	op: "Success",
	prop: "value",
	[evaluate](fiber) {
		const cont = fiber.getCont(contA);
		return cont ? cont[contA](this[args], fiber, this) : fiber.yieldWith(this);
	}
});
/** @internal */
const StackTraceKey = { key: "effect/Cause/StackTrace" };
/** @internal */
const InterruptorStackTrace = { key: "effect/Cause/InterruptorStackTrace" };
/** @internal */
const exitFailCause = /*#__PURE__*/ makeExit({
	op: "Failure",
	prop: "cause",
	[evaluate](fiber) {
		let cause = this[args];
		let annotated = false;
		if (fiber.cache.stackFrame) {
			cause = causeAnnotate(cause, { mapUnsafe: /* @__PURE__ */ new Map([[StackTraceKey.key, fiber.cache.stackFrame]]) });
			annotated = true;
		}
		let cont = fiber.getCont(contE);
		const interruptedCause = fiber._interruptedCause;
		if (interruptedCause && fiber.interruptible) {
			let skippedHandler = false;
			while (cont && fiber.interruptible) {
				skippedHandler ||= identifier in cont;
				cont = fiber.getCont(contE);
			}
			if (skippedHandler) cause = causeFromReasons(cause.reasons.filter((reason) => reason._tag !== "Fail"));
			cause = causeCombine(cause, interruptedCause);
			annotated = true;
		}
		return cont ? cont[contE](cause, fiber, annotated ? void 0 : this) : fiber.yieldWith(annotated ? exitFailCause(cause) : this);
	}
});
/** @internal */
const exitFail = (e) => exitFailCause(causeFail(e));
/** @internal */
const exitDie = (defect) => exitFailCause(causeDie(defect));
/** @internal */
const withFiber$1 = /*#__PURE__*/ makePrimitive({
	op: "WithFiber",
	[evaluate](fiber) {
		return this[args](fiber);
	}
});
/** @internal */
const YieldableError = /*#__PURE__*/ function() {
	class YieldableError extends globalThis.Error {}
	const proto = /*#__PURE__*/ makePrimitiveProto({
		op: "YieldableError",
		[evaluate]() {
			return exitFail(this);
		}
	});
	delete proto.toString;
	Object.assign(YieldableError.prototype, proto);
	return YieldableError;
}();
/** @internal */
const Error$2 = /*#__PURE__*/ function() {
	const plainArgsSymbol = /*#__PURE__*/ Symbol.for("effect/Data/Error/plainArgs");
	return class Base extends YieldableError {
		constructor(args) {
			super(args?.message, args?.cause ? { cause: args.cause } : void 0);
			if (args) {
				assignProperties(this, args);
				Object.defineProperty(this, plainArgsSymbol, {
					value: args,
					enumerable: false
				});
			}
		}
		toJSON() {
			return {
				...this[plainArgsSymbol],
				...this
			};
		}
	};
}();
/** @internal */
const TaggedError$1 = (tag) => {
	class Base extends Error$2 {
		_tag = tag;
	}
	Base.prototype.name = tag;
	return Base;
};
/** @internal */
const NoSuchElementErrorTypeId = "~effect/Cause/NoSuchElementError";
/** @internal */
var NoSuchElementError = class extends (/*#__PURE__*/ TaggedError$1("NoSuchElementError")) {
	[NoSuchElementErrorTypeId] = NoSuchElementErrorTypeId;
	constructor(message) {
		super({ message });
	}
};
/** @internal */
const DoneTypeId = "~effect/Cause/Done";
/** @internal */
const isDone$2 = (u) => hasProperty(u, DoneTypeId);
const DoneVoid = {
	[DoneTypeId]: DoneTypeId,
	_tag: "Done",
	value: void 0
};
/** @internal */
const Done$1 = (value) => {
	if (value === void 0) return DoneVoid;
	return {
		[DoneTypeId]: DoneTypeId,
		_tag: "Done",
		value
	};
};
const doneVoid = /*#__PURE__*/ exitFail(DoneVoid);
/** @internal */
const done$2 = (value) => {
	if (value === void 0) return doneVoid;
	return exitFail(Done$1(value));
};
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Effectable.js
/**
* Create a low-level `Effect` prototype.
*
* **When to use**
*
* Use when you need to create a custom Effect-like value without extending a
* class, by providing a label and an evaluate function that receives the
* current fiber.
*
* **Details**
*
* When the effect is evaluated, it calls `evaluate` with the current fiber.
*
* @see {@link Class} for a class-based approach to defining custom Effect values
* @see {@link Mixin} for wrapping an existing class constructor
*
* @stability stable
* @category prototypes
* @since 4.0.0
*/
const Prototype = (options) => makePrimitiveProto({
	op: options.label,
	[evaluate]: options.evaluate
});
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/option.js
/**
* @since 2.0.0
*/
const TypeId$32 = "~effect/Option";
const CommonProto$1 = {
	[TypeId$32]: { _A: (_) => _ },
	...PipeInspectableProto,
	[Symbol.iterator]() {
		return new SingleShotGen(this);
	}
};
const SomeProto = /*#__PURE__*/ Object.defineProperty(/*#__PURE__*/ Object.assign(/*#__PURE__*/ Object.create(CommonProto$1), {
	_tag: "Some",
	_op: "Some",
	[symbol](that) {
		return isOption(that) && isSome$1(that) && equals$1(this.value, that.value);
	},
	[symbol$1]() {
		return combine(hash(this._tag))(hash(this.value));
	},
	toString() {
		return `some(${format$1(this.value)})`;
	},
	toJSON() {
		return {
			_id: "Option",
			_tag: this._tag,
			value: toJson(this.value)
		};
	}
}), "valueOrUndefined", { get() {
	return this.value;
} });
const NoneHash = /*#__PURE__*/ hash("None");
const NoneProto = /*#__PURE__*/ Object.assign(/*#__PURE__*/ Object.create(CommonProto$1), {
	_tag: "None",
	_op: "None",
	valueOrUndefined: void 0,
	[symbol](that) {
		return isOption(that) && isNone$1(that);
	},
	[symbol$1]() {
		return NoneHash;
	},
	toString() {
		return `none()`;
	},
	toJSON() {
		return {
			_id: "Option",
			_tag: this._tag
		};
	}
});
/** @internal */
const isOption = (input) => hasProperty(input, TypeId$32);
/** @internal */
const isNone$1 = (fa) => fa._tag === "None";
/** @internal */
const isSome$1 = (fa) => fa._tag === "Some";
/** @internal */
const none$1 = /*#__PURE__*/ Object.create(NoneProto);
/** @internal */
const SomeImpl = function(value) {
	this.value = value;
};
SomeImpl.prototype = SomeProto;
/** @internal */
const some$1 = (value) => new SomeImpl(value);
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/result.js
const TypeId$31 = "~effect/Result";
const CommonProto = {
	[TypeId$31]: {
		/* v8 ignore next 2 */
		_A: (_) => _,
		_E: (_) => _
	},
	...PipeInspectableProto,
	[Symbol.iterator]() {
		return new SingleShotGen(this);
	}
};
const SuccessProto = /*#__PURE__*/ Object.assign(/*#__PURE__*/ Object.create(CommonProto), {
	_tag: "Success",
	_op: "Success",
	[symbol](that) {
		return isResult(that) && isSuccess$2(that) && equals$1(this.success, that.success);
	},
	[symbol$1]() {
		return combine(hash(this._tag))(hash(this.success));
	},
	toString() {
		return `success(${format$1(this.success)})`;
	},
	toJSON() {
		return {
			_id: "Result",
			_tag: this._tag,
			value: toJson(this.success)
		};
	}
});
const FailureProto = /*#__PURE__*/ Object.assign(/*#__PURE__*/ Object.create(CommonProto), {
	_tag: "Failure",
	_op: "Failure",
	[symbol](that) {
		return isResult(that) && isFailure$2(that) && equals$1(this.failure, that.failure);
	},
	[symbol$1]() {
		return combine(hash(this._tag))(hash(this.failure));
	},
	toString() {
		return `failure(${format$1(this.failure)})`;
	},
	toJSON() {
		return {
			_id: "Result",
			_tag: this._tag,
			failure: toJson(this.failure)
		};
	}
});
/** @internal */
const isResult = (input) => hasProperty(input, TypeId$31);
/** @internal */
const isFailure$2 = (result) => result._tag === "Failure";
/** @internal */
const isSuccess$2 = (result) => result._tag === "Success";
/** @internal */
const FailureImpl = function(failure) {
	this.failure = failure;
};
FailureImpl.prototype = FailureProto;
/** @internal */
const fail$7 = (failure) => new FailureImpl(failure);
/** @internal */
const SuccessImpl = function(success) {
	this.success = success;
};
SuccessImpl.prototype = SuccessProto;
/** @internal */
const succeed$7 = (success) => new SuccessImpl(success);
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Order.js
/**
* Defines comparison functions for ordered values.
*
* An `Order<A>` compares two `A` values and returns whether the first is less
* than, equal to, or greater than the second. Orders are used for sorting,
* choosing minimum or maximum values, checking ranges, and building ordered data
* structures. This module includes built-in orders, constructors for custom
* orders, tools for reversing and combining comparisons, tuple and struct
* helpers, comparison predicates, clamping, and reducer support.
*
* @stability stable
* @since 2.0.0
*/
/**
* Creates a new `Order` instance from a comparison function.
*
* **When to use**
*
* Use when you need a sorting rule not covered by the built-in orders or input
* mapping helpers, and you can provide a total comparison.
*
* **Details**
*
* Uses reference equality (`===`) as a shortcut: if `self === that`, it returns
* `0` without calling the comparison function. The comparison function should
* return `-1`, `0`, or `1`, and the returned order satisfies total ordering
* laws when the comparison function does.
*
* **Example** (Creating an Order)
*
* ```ts import.meta.vitest
* import { Order } from "effect"
*
* const byAge = Order.make<{ name: string; age: number }>((self, that) => {
*   if (self.age < that.age) return -1
*   if (self.age > that.age) return 1
*   return 0
* })
*
* byAge({ name: "Alice", age: 30 }, { name: "Bob", age: 25 }) // => 1
* byAge({ name: "Alice", age: 25 }, { name: "Bob", age: 30 }) // => -1
* ```
*
* @see {@link mapInput} to transform an order by mapping the input type
* @see {@link combine} to combine multiple orders
* @stability stable
* @category constructors
* @since 2.0.0
*/
function make$28(compare) {
	return (self, that) => self === that ? 0 : compare(self, that);
}
/**
* Order instance for strings that compares them lexicographically using JavaScript's `<` operator.
*
* **When to use**
*
* Use when you need lexicographic string ordering.
*
* **Details**
*
* Uses lexicographic dictionary ordering. The empty string is less than any
* non-empty string, and comparisons are case-sensitive.
*
* **Example** (Ordering strings)
*
* ```ts import.meta.vitest
* import { Order } from "effect"
*
* Order.String("apple", "banana") // => -1
* Order.String("banana", "apple") // => 1
* Order.String("apple", "apple") // => 0
* ```
*
* @see {@link mapInput} to compare objects by a string property
* @see {@link Struct} to combine with other orders for struct comparison
* @stability stable
* @category instances
* @since 4.0.0
*/
const String$5 = /*#__PURE__*/ make$28((self, that) => self < that ? -1 : 1);
/**
* Order instance for numbers that compares them numerically.
*
* **When to use**
*
* Use when you need numeric ordering for numbers.
*
* **Details**
*
* `0` is considered equal to `-0`. All `NaN` values are considered equal to
* each other, and any `NaN` is considered less than any non-`NaN` number. All
* other values use standard numeric comparison.
*
* **Example** (Ordering numbers)
*
* ```ts import.meta.vitest
* import { Order } from "effect"
*
* Order.Number(1, 1) // => 0
* Order.Number(1, 2) // => -1
* Order.Number(2, 1) // => 1
*
* Order.Number(0, -0) // => 0
* Order.Number(NaN, 1) // => -1
* ```
*
* @see {@link mapInput} to compare objects by a number property
* @see {@link BigInt} for bigint comparisons
* @stability stable
* @category instances
* @since 4.0.0
*/
const Number$4 = /*#__PURE__*/ make$28((self, that) => {
	if (globalThis.Number.isNaN(self) && globalThis.Number.isNaN(that)) return 0;
	if (globalThis.Number.isNaN(self)) return -1;
	if (globalThis.Number.isNaN(that)) return 1;
	return self < that ? -1 : 1;
});
/**
* Transforms an `Order` on type `A` into an `Order` on type `B` by providing a function that
* maps values of type `B` to values of type `A`.
*
* **When to use**
*
* Use when you need to adapt an `Order` to compare a larger value by one
* derived property.
*
* **Details**
*
* Applies the mapping function to both values before comparison. The mapping
* function should be pure and not have side effects so the ordering properties
* of the original order are preserved.
*
* **Example** (Mapping Input)
*
* ```ts import.meta.vitest
* import { Order } from "effect"
*
* const byLength = Order.mapInput(Order.Number, (s: string) => s.length)
*
* byLength("a", "bb") // => -1
* byLength("bb", "a") // => 1
* byLength("aa", "bb") // => 0
* ```
*
* @see {@link combine} to combine mapped orders for multi-criteria comparison
* @see {@link Struct} to create orders for structs with multiple fields
* @stability stable
* @category mapping
* @since 2.0.0
*/
const mapInput = /*#__PURE__*/ dual(2, (self, f) => make$28((b1, b2) => self(f(b1), f(b2))));
/**
* Checks whether one value is strictly greater than another according to the given order.
*
* **When to use**
*
* Use when you need a boolean greater-than predicate using an `Order`.
*
* **Details**
*
* Returns `true` if the order returns `1`, meaning the first value is greater
* than the second. Equal or lesser values return `false`.
*
* **Example** (Checking greater-than comparisons)
*
* ```ts import.meta.vitest
* import { Order } from "effect"
*
* const isGreaterThanNumber = Order.isGreaterThan(Order.Number)
*
* isGreaterThanNumber(2, 1) // => true
* isGreaterThanNumber(1, 2) // => false
* isGreaterThanNumber(1, 1) // => false
* ```
*
* @see {@link isGreaterThanOrEqualTo} for non-strict greater than or equal
* @see {@link isLessThan} for strict less than
* @stability stable
* @category predicates
* @since 4.0.0
*/
const isGreaterThan$1 = (O) => dual(2, (self, that) => O(self, that) === 1);
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Option.js
/**
* Creates an `Option` representing the absence of a value.
*
* **When to use**
*
* Use to represent a missing or uninitialized value, such as returning "no
* result" from a function.
*
* **Details**
*
* - Returns `Option<never>`, which is a subtype of `Option<A>` for any `A`
* - Always returns the same singleton instance
*
* **Example** (Creating an empty Option)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* //      ┌─── Option<never>
* //      ▼
* const noValue = Option.none() // => Option.none()
* ```
*
* @see {@link some} for the opposite operation.
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const none = () => none$1;
/**
* Wraps the given value into an `Option` to represent its presence.
*
* **When to use**
*
* Use to wrap a known present value as `Option`
* - Returning a successful result from a partial function
*
* **Details**
*
* - Always returns `Some<A>`
* - Does not filter `null` or `undefined`; use {@link fromNullishOr} for that
*
* **Example** (Wrapping a value)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* //      ┌─── Option<number>
* //      ▼
* const value = Option.some(1) // => Option.some(1)
* ```
*
* @see {@link none} for the opposite operation.
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const some = some$1;
/**
* Checks whether an `Option` is `None` (absent).
*
* **When to use**
*
* Use when you need to branch on an absent `Option` before accessing `.value`.
*
* **Details**
*
* - Acts as a type guard, narrowing to `None<A>`
*
* **Example** (Checking for None)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* Option.isNone(Option.some(1)) // => false
* Option.isNone(Option.none()) // => true
* ```
*
* @see {@link isSome} for the opposite check.
*
* @stability stable
* @category guards
* @since 2.0.0
*/
const isNone = isNone$1;
/**
* Checks whether an `Option` contains a value (`Some`).
*
* **When to use**
*
* Use when you need to branch on a present `Option` before accessing `.value`.
*
* **Details**
*
* - Acts as a type guard, narrowing to `Some<A>`
*
* **Example** (Checking for Some)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* Option.isSome(Option.some(1)) // => true
* Option.isSome(Option.none()) // => false
* ```
*
* @see {@link isNone} for the opposite check.
*
* @stability stable
* @category guards
* @since 2.0.0
*/
const isSome = isSome$1;
/**
* Pattern-matches on an `Option`, handling both `None` and `Some` cases.
*
* **When to use**
*
* Use when you need to handle both `Some` and `None` in one expression and
* transform an `Option` into a plain value.
*
* **Details**
*
* - If `None`, calls `onNone` and returns its result
* - If `Some`, calls `onSome` with the value and returns its result
* - Supports the `dual` API (data-last and data-first)
*
* **Example** (Matching on an Option)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* Option.match(Option.some(1), {
*   onNone: () => "Option is empty",
*   onSome: (value) => `Option has a value: ${value}`
* }) // => "Option has a value: 1"
* ```
*
* @see {@link getOrElse} for unwrapping with a default
*
* @stability stable
* @category pattern matching
* @since 2.0.0
*/
const match$3 = /*#__PURE__*/ dual(2, (self, { onNone, onSome }) => isNone(self) ? onNone() : onSome(self.value));
/**
* Extracts the value from a `Some`, or evaluates a fallback thunk on `None`.
*
* **When to use**
*
* Use when providing a default value for an absent `Option`
* - Unwrapping with lazy evaluation of the fallback
*
* **Details**
*
* - `Some` → returns the inner value
* - `None` → calls `onNone()` and returns its result
* - `onNone` is only called when needed (lazy)
*
* **Example** (Unwrapping with a fallback)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* Option.some(1).pipe(Option.getOrElse(() => 0)) // => 1
* Option.none().pipe(Option.getOrElse(() => 0)) // => 0
* ```
*
* @see {@link getOrNull} to fall back to `null`
* @see {@link getOrUndefined} to fall back to `undefined`
* @see {@link getOrThrow} to throw on `None`
*
* @stability stable
* @category getters
* @since 2.0.0
*/
const getOrElse = /*#__PURE__*/ dual(2, (self, onNone) => isNone(self) ? onNone() : self.value);
/**
* Returns the fallback `Option` if `self` is `None`; otherwise returns `self`.
*
* **When to use**
*
* Use when you need a lazy fallback `Option`, such as when building priority
* chains of optional values.
*
* **Details**
*
* - `Some` → returns `self` unchanged
* - `None` → evaluates and returns `that()`
* - `that` is lazily evaluated
*
* **Example** (Providing a fallback Option)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* Option.none().pipe(Option.orElse(() => Option.some("b"))) // => Option.some("b")
* Option.some("a").pipe(Option.orElse(() => Option.some("b"))) // => Option.some("a")
* ```
*
* @see {@link orElseSome} to wrap the fallback value in `Some` automatically
* @see {@link firstSomeOf} to pick the first `Some` from a collection
*
* @stability stable
* @category error handling
* @since 2.0.0
*/
const orElse = /*#__PURE__*/ dual(2, (self, that) => isNone(self) ? that() : self);
/**
* Converts a nullable value (`null` or `undefined`) into an `Option`.
*
* **When to use**
*
* Use when you need JavaScript nullish values to become absence at an API
* boundary while all other values, including falsy ones, remain present.
*
* **Details**
*
* - `null` or `undefined` → `None`
* - Any other value → `Some` (typed as `NonNullable<A>`)
*
* **Example** (Converting nullable values to an Option)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* Option.fromNullishOr(undefined) // => Option.none()
* Option.fromNullishOr(null) // => Option.none()
* Option.fromNullishOr(1) // => Option.some(1)
* ```
*
* @see {@link fromNullOr} to only treat `null` as absent
* @see {@link fromUndefinedOr} to only treat `undefined` as absent
* @see {@link liftNullishOr} to lift a nullable-returning function
*
* @stability stable
* @category converting
* @since 4.0.0
*/
const fromNullishOr = (a) => a == null ? none() : some(a);
/**
* Converts a possibly `undefined` value into an `Option`, leaving `null`
* as a valid `Some`.
*
* **When to use**
*
* Use when you want to treat only `undefined` as absent while preserving `null`
* as a meaningful value.
*
* **Details**
*
* - `undefined` → `None`
* - Any other value (including `null`) → `Some`
*
* **Example** (Converting possibly undefined values to an Option)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* Option.fromUndefinedOr(undefined) // => Option.none()
* Option.fromUndefinedOr(null) // => Option.some(null)
* Option.fromUndefinedOr(42) // => Option.some(42)
* ```
*
* @see {@link fromNullishOr} to treat both `null` and `undefined` as absent
* @see {@link fromNullOr} to only treat `null` as absent
*
* @stability stable
* @category converting
* @since 4.0.0
*/
const fromUndefinedOr = (a) => a === void 0 ? none() : some(a);
/**
* Converts a possibly `null` value into an `Option`, leaving `undefined`
* as a valid `Some`.
*
* **When to use**
*
* Use when you want to treat only `null` as absent while preserving
* `undefined` as a meaningful value.
*
* **Details**
*
* - `null` → `None`
* - Any other value (including `undefined`) → `Some`
*
* **Example** (Converting possibly null values to an Option)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* Option.fromNullOr(null) // => Option.none()
* Option.fromNullOr(undefined) // => Option.some(undefined)
* Option.fromNullOr(42) // => Option.some(42)
* ```
*
* @see {@link fromNullishOr} to treat both `null` and `undefined` as absent
* @see {@link fromUndefinedOr} to only treat `undefined` as absent
*
* @stability stable
* @category converting
* @since 4.0.0
*/
const fromNullOr = (a) => a === null ? none() : some(a);
/**
* Extracts the value from a `Some`, or returns `undefined` for `None`.
*
* **When to use**
*
* Use when you need to pass absent `Option` values to APIs that expect
* `undefined`.
*
* **Details**
*
* - `Some` → the inner value
* - `None` → `undefined`
*
* **Example** (Unwrapping to undefined)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* Option.getOrUndefined(Option.some(1)) // => 1
* Option.getOrUndefined(Option.none()) // => undefined
* ```
*
* @see {@link getOrNull} to return `null` instead
* @see {@link getOrElse} for a custom fallback
*
* @stability stable
* @category getters
* @since 2.0.0
*/
const getOrUndefined$1 = /*#__PURE__*/ getOrElse(constUndefined);
/**
* Transforms the value inside a `Some` using the provided function, leaving
* `None` unchanged.
*
* **When to use**
*
* Use to apply a pure transformation to an `Option`'s present value, especially
* when chaining transformations in a pipeline.
*
* **Details**
*
* - `Some` → applies `f` and wraps the result in a new `Some`
* - `None` → returns `None` unchanged
*
* **Example** (Mapping over an Option)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* Option.map(Option.some(2), (n) => n * 2) // => Option.some(4)
* Option.map(Option.none(), (n: number) => n * 2) // => Option.none()
* ```
*
* @see {@link flatMap} when `f` returns an `Option`
* @see {@link as} to replace the value with a constant
*
* @stability stable
* @category mapping
* @since 2.0.0
*/
const map$9 = /*#__PURE__*/ dual(2, (self, f) => isNone(self) ? none() : some(f(self.value)));
/**
* Applies a function that returns an `Option` to the value of a `Some`,
* flattening the result. Returns `None` if the input is `None`.
*
* **When to use**
*
* Use when you need to chain dependent `Option` computations where each step
* may return `None`.
*
* **Details**
*
* - `Some` → applies `f` to the value and returns its `Option` result
* - `None` → returns `None` without calling `f`
* - Equivalent to `map` followed by {@link flatten}
*
* **Example** (Chaining optional lookups)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* interface User {
*   readonly name: string
*   readonly address: Option.Option<{ readonly street: Option.Option<string> }>
* }
*
* const user: User = {
*   name: "John",
*   address: Option.some({ street: Option.some("123 Main St") })
* }
*
* user.address.pipe(
*   Option.flatMap((addr) => addr.street)
* ) // => Option.some("123 Main St")
* ```
*
* @see {@link map} when `f` returns a plain value
* @see {@link andThen} for a more flexible variant
* @see {@link flatten} to unwrap a nested `Option<Option<A>>`
*
* @stability stable
* @category sequencing
* @since 2.0.0
*/
const flatMap$4 = /*#__PURE__*/ dual(2, (self, f) => isNone(self) ? none() : f(self.value));
/**
* Flattens a nested `Option<Option<A>>` into `Option<A>`.
*
* **When to use**
*
* Use when you need to remove one layer of nested `Option`.
*
* **Details**
*
* - `Some(Some(value))` → `Some(value)`
* - `Some(None)` → `None`
* - `None` → `None`
*
* **Example** (Flattening nested Options)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* Option.flatten(Option.some(Option.some("value"))) // => Option.some("value")
* Option.flatten(Option.some(Option.none())) // => Option.none()
* ```
*
* @see {@link flatMap} which is `map` + `flatten`
*
* @stability stable
* @category sequencing
* @since 2.0.0
*/
const flatten$3 = /*#__PURE__*/ flatMap$4(identity);
/**
* Filters an `Option` using a predicate. Returns `None` if the predicate is
* not satisfied or the input is `None`.
*
* **When to use**
*
* Use when you need to discard an `Option`'s present value when it does not
* meet a condition, while narrowing the type via a refinement predicate.
*
* **Details**
*
* - `None` → `None`
* - `Some` where `predicate(value)` is `true` → `Some(value)`
* - `Some` where `predicate(value)` is `false` → `None`
* - Supports refinements for type narrowing
*
* **Example** (Filtering with a predicate)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* const removeEmpty = (input: Option.Option<string>) =>
*   Option.filter(input, (value) => value !== "")
*
* removeEmpty(Option.some("hello")) // => Option.some("hello")
* removeEmpty(Option.some("")) // => Option.none()
* removeEmpty(Option.none()) // => Option.none()
* ```
*
* @see {@link filterMap} to transform and filter simultaneously
* @see {@link exists} to test without filtering
*
* @stability stable
* @category filtering
* @since 2.0.0
*/
const filter$1 = /*#__PURE__*/ dual(2, (self, predicate) => isNone(self) ? none() : predicate(self.value) ? some(self.value) : none());
/**
* Checks whether an `Option` contains a value equivalent to the given one, using a
* custom `Equivalence`.
*
* **When to use**
*
* Use when you need to test whether an `Option` contains a value using a
* custom equality check.
*
* **Details**
*
* - `Some` where `isEquivalent(value, a)` is `true` → `true`
* - `Some` where not equivalent, or `None` → `false`
*
* **Example** (Checking with custom equivalence)
*
* ```ts import.meta.vitest
* import { Equivalence, Option } from "effect"
*
* const check = Option.containsWith(Equivalence.strictEqual<number>())
*
* Option.some(2).pipe(check(2)) // => true
* Option.some(1).pipe(check(2)) // => false
* Option.none().pipe(check(2)) // => false
* ```
*
* @see {@link contains} for a version using default equality
*
* @stability stable
* @category predicates
* @since 2.0.0
*/
const containsWith = (isEquivalent) => dual(2, (self, a) => isNone(self) ? false : isEquivalent(self.value, a));
/**
* Checks whether an `Option` contains a value equal to the given one, using default
* structural equality.
*
* **When to use**
*
* Use when you need a quick membership test for an `Option` value using
* standard equality.
*
* **Details**
*
* - `Some` where `Equal.equals(value, a)` is `true` → `true`
* - `Some` where not equal, or `None` → `false`
*
* **Example** (Checking containment)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* Option.some(2).pipe(Option.contains(2)) // => true
* Option.some(1).pipe(Option.contains(2)) // => false
* Option.none().pipe(Option.contains(2)) // => false
* ```
*
* @see {@link containsWith} for custom equality
* @see {@link exists} to test with a predicate
*
* @stability stable
* @category predicates
* @since 2.0.0
*/
const contains = /*#__PURE__*/ containsWith(/*#__PURE__*/ asEquivalence());
/**
* Checks whether the value in a `Some` satisfies a predicate or refinement.
*
* **When to use**
*
* Use to check a condition on an optional value without unwrapping
*
* **Details**
*
* - `None` → `false`
* - `Some` where `predicate(value)` is `true` → `true`
* - `Some` where `predicate(value)` is `false` → `false`
* - With a refinement, narrows the `Option` type on `true`
*
* **Example** (Testing a condition)
*
* ```ts import.meta.vitest
* import { Option } from "effect"
*
* const isEven = (n: number) => n % 2 === 0
*
* Option.some(2).pipe(Option.exists(isEven)) // => true
* Option.some(1).pipe(Option.exists(isEven)) // => false
* Option.none().pipe(Option.exists(isEven)) // => false
* ```
*
* @see {@link filter} to keep or discard based on a predicate
* @see {@link contains} to test for a specific value
*
* @stability stable
* @category predicates
* @since 2.0.0
*/
const exists = /*#__PURE__*/ dual(2, (self, refinement) => isNone(self) ? false : refinement(self.value));
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Context.js
/**
* Runtime type identifier attached to `Context` service keys and used by
* `isKey` to recognize them.
*
* @stability stable
* @category type IDs
* @since 4.0.0
*/
const ServiceTypeId = "~effect/Context/Service";
/**
* Creates a `Context` service key.
*
* **When to use**
*
* Use when you need to define a context service key for a dependency that must
* be provided by the surrounding context.
*
* **Details**
*
* Call `Context.Service("Key")` for a function-style key, or use the two-stage
* form `Context.Service<Self, Shape>()("Key")` for class-style service
* declarations. The returned key can be yielded as an Effect and passed to
* `Context.make`, `Context.add`, and the Context getter functions.
*
* **Gotchas**
*
* The string key is the runtime identity of the service. Reusing the same key
* string for unrelated services makes them occupy the same slot in a
* `Context`.
*
* **Example** (Creating service keys)
*
* ```ts import.meta.vitest
* import { Context } from "effect"
*
* // Create a simple service
* const Database = Context.Service<{
*   query: (sql: string) => string
* }>("Database")
*
* // Create a service class
* class Config extends Context.Service<Config, {
*   port: number
* }>()("Config") {}
*
* // Use the services to create contexts
* const db = Context.make(Database, {
*   query: (sql) => `Result: ${sql}`
* })
* const config = Context.make(Config, { port: 8080 })
* Context.get(db, Database).query("SELECT 1") // => "Result: SELECT 1"
* Context.get(config, Config).port // => 8080
* ```
*
* @see {@link Reference} for service keys with default values
*
* @stability stable
* @category services
* @since 4.0.0
*/
const Service = function() {
	function KeyClass() {}
	const self = KeyClass;
	Object.setPrototypeOf(self, ServiceProto);
	const init = (key, options) => {
		self.key = key;
		if (options?.defaultValue) {
			self[ReferenceTypeId] = ReferenceTypeId;
			self.defaultValue = options.defaultValue;
		}
		if (options?.make) self.make = options.make;
		if (options?.fiberCached) cacheKeys.add(key);
		return self;
	};
	return arguments.length > 0 ? init(arguments[0], arguments[1]) : init;
};
const ServiceProto = {
	[ServiceTypeId]: ServiceTypeId,
	.../*#__PURE__*/ Prototype({
		label: "Service",
		evaluate(fiber) {
			return exitSucceed(get$4(fiber.context, this));
		}
	}),
	toJSON() {
		return {
			_id: "Service",
			key: this.key
		};
	},
	of(self) {
		return self;
	},
	context(self) {
		return make$27(this, self);
	},
	use(f) {
		return withFiber$1((fiber) => f(get$4(fiber.context, this)));
	},
	useSync(f) {
		return withFiber$1((fiber) => exitSucceed(f(get$4(fiber.context, this))));
	}
};
const cacheKeys = /*#__PURE__*/ new Set();
const ReferenceTypeId = "~effect/Context/Reference";
const TypeId$30 = "~effect/Context";
const MaxDepth = 8;
const FlattenAfterBaseHits = 8;
const makeImpl = (cacheRoot, base, overlay, depth) => {
	const self = Object.create(Proto$9);
	self.cacheRoot = cacheRoot ?? self;
	self.base = base;
	self.overlay = overlay;
	self.depth = depth;
	self._flat = void 0;
	self.baseHits = 0;
	return self;
};
const applyOverlays = (map, overlay) => {
	if (!overlay) return;
	applyOverlays(map, overlay.parent);
	map.set(overlay.key, overlay.value);
};
const flatten$2 = (self) => {
	if (self._flat) return self._flat;
	if (!self.overlay) return self._flat = self.base;
	const map = new Map(self.base);
	applyOverlays(map, self.overlay);
	return self._flat = map;
};
const withFlat = (self, f) => {
	const map = new Map(self.mapUnsafe);
	f(map);
	return makeUnsafe$9(map);
};
const notFound = /*#__PURE__*/ Symbol();
const lookup = (self, key) => {
	const impl = self;
	for (let overlay = impl.overlay; overlay; overlay = overlay.parent) if (overlay.key === key) return overlay.value;
	const value = impl.base.get(key);
	if (value === void 0 && !impl.base.has(key)) return notFound;
	if (impl.overlay && ++impl.baseHits >= impl.base.size && impl.baseHits >= FlattenAfterBaseHits) {
		impl.base = flatten$2(impl);
		impl.overlay = void 0;
		impl.depth = 0;
	}
	return value;
};
/**
* Creates a `Context` from an existing service map.
*
* **When to use**
*
* Use when constructing a low-level `Context` from a trusted map whose lifecycle
* you control.
*
* **Gotchas**
*
* The provided map is retained without copying and must not be mutated after
* construction. Prefer `empty`, `make`, `add`, or `merge` for normal Context
* construction.
*
* **Example** (Creating a context from a map)
*
* ```ts import.meta.vitest
* import { Context } from "effect"
*
* // Create a context from a Map (unsafe)
* const map = new Map([
*   ["Logger", { log: (_msg: string) => {} }]
* ])
*
* const context = Context.makeUnsafe(map)
* context.mapUnsafe.size // => 1
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const makeUnsafe$9 = (mapUnsafe) => makeImpl(void 0, mapUnsafe, void 0, 0);
const Proto$9 = {
	get mapUnsafe() {
		return flatten$2(this);
	},
	...PipeInspectableProto,
	[TypeId$30]: { _Services: (_) => _ },
	toJSON() {
		return {
			_id: "Context",
			services: Array.from(this.mapUnsafe).map(([key, value]) => ({
				key,
				value
			}))
		};
	},
	[symbol](that) {
		if (!isContext$1(that)) return false;
		const self = this.mapUnsafe;
		const other = that.mapUnsafe;
		if (self.size !== other.size) return false;
		for (const [key, value] of self) if (!other.has(key) || !equals$1(value, other.get(key))) return false;
		return true;
	},
	[symbol$1]() {
		return number$1(this.mapUnsafe.size);
	}
};
/** @internal */
const hasSameCache = (self, that) => self.cacheRoot === that.cacheRoot;
/**
* Checks whether the provided argument is a `Context`.
*
* **When to use**
*
* Use to narrow an unknown value before passing it to APIs that require a
* `Context`.
*
* **Details**
*
* This checks the runtime `Context` marker and does not inspect which services
* the context contains.
*
* **Gotchas**
*
* This guard only proves that the value is a `Context`; it does not prove that
* any specific service is present.
*
* **Example** (Checking for contexts)
*
* ```ts import.meta.vitest
* import { Context } from "effect"
* Context.isContext(Context.empty()) // => true
* ```
*
* @see {@link isKey} for checking service keys
* @see {@link isReference} for checking references with defaults
*
* @stability stable
* @category guards
* @since 2.0.0
*/
const isContext$1 = (u) => hasProperty(u, TypeId$30);
/**
* Checks whether the provided argument is a `Reference`.
*
* **Example** (Checking for references)
*
* ```ts import.meta.vitest
* import { Context } from "effect"
*
* const LoggerRef = Context.Reference("Logger", {
*   defaultValue: () => ({ log: (_msg: string) => {} })
* })
*
* Context.isReference(LoggerRef) // => true
* Context.isReference(Context.Service("Key")) // => false
* ```
*
* @stability stable
* @category guards
* @since 3.11.0
*/
const isReference = (u) => !!u[ReferenceTypeId];
/**
* Returns an empty `Context`.
*
* **Example** (Creating an empty context)
*
* ```ts import.meta.vitest
* import { Context } from "effect"
* Context.empty().mapUnsafe.size // => 0
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const empty$8 = () => emptyContext;
const emptyContext = /*#__PURE__*/ makeUnsafe$9(/*#__PURE__*/ new Map());
/**
* Creates a new `Context` with a single service associated to the key.
*
* **Example** (Creating a context with one service)
*
* ```ts import.meta.vitest
* import { Context } from "effect"
*
* const Port = Context.Service<{ PORT: number }>("Port")
*
* const context = Context.make(Port, { PORT: 8080 })
*
* Context.get(context, Port).PORT // => 8080
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const make$27 = (key, service) => makeUnsafe$9(/* @__PURE__ */ new Map([[key.key, service]]));
/**
* Adds a service to a given `Context`.
*
* **When to use**
*
* Use when you need to store a known service value in a `Context`.
*
* **Details**
*
* If the context already contains the same service key, the new service
* replaces the previous one.
*
* **Example** (Adding a service to a context)
*
* ```ts import.meta.vitest
* import { Context, pipe } from "effect"
*
* const Port = Context.Service<{ PORT: number }>("Port")
* const Timeout = Context.Service<{ TIMEOUT: number }>("Timeout")
*
* const someContext = Context.make(Port, { PORT: 8080 })
*
* const context = pipe(
*   someContext,
*   Context.add(Timeout, { TIMEOUT: 5000 })
* )
*
* const values = [Context.get(context, Port).PORT, Context.get(context, Timeout).TIMEOUT]
* values // => [8080, 5000]
* ```
*
* @see {@link addOrOmit} for adding or removing a service from an `Option`
*
* @stability stable
* @category combining
* @since 2.0.0
*/
const add = /*#__PURE__*/ dual(3, (self, key, service) => addUnsafe$1(self, key.key, service));
/**
* Adds a service by key to a given `Context` using a string key.
*
* @stability stable
* @category combining
* @since 4.0.0
*/
const addUnsafe$1 = (self, key, service) => {
	const impl = self;
	const cacheRoot = cacheKeys.has(key) ? void 0 : impl.cacheRoot;
	if (impl.depth >= MaxDepth) {
		const map = new Map(impl._flat ?? impl.base);
		if (!impl._flat) applyOverlays(map, impl.overlay);
		map.set(key, service);
		return makeImpl(cacheRoot, map, void 0, 0);
	}
	return makeImpl(cacheRoot, impl.base, {
		key,
		value: service,
		parent: impl.overlay
	}, impl.depth + 1);
};
/**
* Returns the service currently stored for a key, or `undefined` when the key
* is absent.
*
* **When to use**
*
* Use when you need to read the service stored for a key without resolving
* `Context.Reference` defaults.
*
* **Gotchas**
*
* This is a raw lookup and does not resolve default values for
* `Context.Reference` keys.
*
* @see {@link getOption} for a reference-aware optional lookup
*
* @stability stable
* @category getters
* @since 4.0.0
*/
const getOrUndefined = /*#__PURE__*/ dual(2, (self, key) => getOrUndefinedUnsafe(self, key.key));
/** @internal */
const getOrUndefinedUnsafe = (self, key) => {
	const value = lookup(self, key);
	return value === notFound ? void 0 : value;
};
/**
* Gets the service for a key, throwing if an absent non-reference key cannot be
* resolved.
*
* **When to use**
*
* Use when you need to read a service from a context whose type does not prove
* the service is present.
*
* **Details**
*
* If the key is a `Context.Reference` and no override is stored in the
* context, its cached default value is returned. For absent non-reference keys,
* this function throws a runtime error.
*
* **Example** (Getting services unsafely)
*
* ```ts import.meta.vitest
* import { Context, Option } from "effect"
*
* const Port = Context.Service<{ PORT: number }>("Port")
* const Timeout = Context.Service<{ TIMEOUT: number }>("Timeout")
*
* const context = Context.make(Port, { PORT: 8080 })
*
* Context.getUnsafe(context, Port).PORT // => 8080
* Context.getOption(context, Timeout) // => Option.none()
* ```
*
* @see {@link get} for type-checked service access
* @see {@link getOption} for optional service access
*
* @stability stable
* @category unsafe
* @since 4.0.0
*/
const getUnsafe$1 = /*#__PURE__*/ dual(2, (self, service) => {
	const value = lookup(self, service.key);
	if (value === notFound) {
		if (isReference(service)) return getDefaultValue(service);
		throw serviceNotFoundError(service);
	}
	return value;
});
/**
* Gets a service from the context that corresponds to the given key.
*
* **When to use**
*
* Use when you need type-checked access to a service already included in the
* context type.
*
* **Example** (Getting a service from a context)
*
* ```ts import.meta.vitest
* import { Context, pipe } from "effect"
*
* const Port = Context.Service<{ PORT: number }>("Port")
* const Timeout = Context.Service<{ TIMEOUT: number }>("Timeout")
*
* const context = pipe(
*   Context.make(Port, { PORT: 8080 }),
*   Context.add(Timeout, { TIMEOUT: 5000 })
* )
*
* Context.get(context, Timeout).TIMEOUT // => 5000
* ```
*
* @see {@link getOption} for optional service access
* @see {@link getOrElse} for fallback values
*
* @stability stable
* @category getters
* @since 2.0.0
*/
const get$4 = getUnsafe$1;
const defaultValueCacheKey = "~effect/Context/defaultValue";
const getDefaultValue = (ref) => {
	if (defaultValueCacheKey in ref) return ref[defaultValueCacheKey];
	return ref[defaultValueCacheKey] = ref.defaultValue();
};
const serviceNotFoundError = (service) => {
	const error = /* @__PURE__ */ new Error(`Service not found${service.key ? `: ${String(service.key)}` : ""}`);
	if (error.stack) {
		const lines = error.stack.split("\n");
		lines.splice(1, 3);
		error.stack = lines.join("\n");
	}
	return error;
};
/**
* Gets the service for a key safely wrapped in an `Option`.
*
* **When to use**
*
* Use when you need to read a `Context` service as an `Option` so absence is
* represented as data.
*
* **Details**
*
* Returns `Option.some` when the service is stored in the context. If the key
* is a `Context.Reference` and no override is stored, returns `Option.some` of
* the cached default value. Missing non-reference keys return `Option.none`.
*
* **Example** (Getting optional services)
*
* ```ts import.meta.vitest
* import { Context, Option } from "effect"
*
* const Port = Context.Service<{ PORT: number }>("Port")
* const Timeout = Context.Service<{ TIMEOUT: number }>("Timeout")
*
* const context = Context.make(Port, { PORT: 8080 })
*
* Context.getOption(context, Port) // => Option.some({ PORT: 8080 })
* Context.getOption(context, Timeout) // => Option.none()
* ```
*
* @see {@link getOrElse} for returning a fallback value directly
*
* @stability stable
* @category getters
* @since 2.0.0
*/
const getOption = /*#__PURE__*/ dual(2, (self, service) => {
	const value = lookup(self, service.key);
	if (value !== notFound) return some(value);
	return isReference(service) ? some(getDefaultValue(service)) : none();
});
/**
* Merges two `Context`s into one.
*
* **When to use**
*
* Use when you need to combine two contexts.
*
* **Details**
*
* When both contexts contain the same service key, the service from `that`
* overrides the service from `self`.
*
* **Example** (Merging two contexts)
*
* ```ts import.meta.vitest
* import { Context } from "effect"
*
* const Port = Context.Service<{ PORT: number }>("Port")
* const Timeout = Context.Service<{ TIMEOUT: number }>("Timeout")
*
* const firstContext = Context.make(Port, { PORT: 8080 })
* const secondContext = Context.make(Timeout, { TIMEOUT: 5000 })
*
* const context = Context.merge(firstContext, secondContext)
*
* const values = [Context.get(context, Port).PORT, Context.get(context, Timeout).TIMEOUT]
* values // => [8080, 5000]
* ```
*
* @see {@link mergeAll} for merging more than two contexts at once
*
* @stability stable
* @category combining
* @since 2.0.0
*/
const merge$3 = /*#__PURE__*/ dual(2, (self, that) => {
	if (self.mapUnsafe.size === 0) return that;
	if (that.mapUnsafe.size === 0) return self;
	return withFlat(self, (map) => that.mapUnsafe.forEach((value, key) => map.set(key, value)));
});
/**
* Merges any number of `Context`s into one.
*
* **When to use**
*
* Use when you need to combine a variadic list of contexts.
*
* **Details**
*
* When multiple contexts contain the same service key, the service from the
* last context with that key is kept.
*
* **Example** (Merging multiple contexts)
*
* ```ts import.meta.vitest
* import { Context } from "effect"
*
* const Port = Context.Service<{ PORT: number }>("Port")
* const Timeout = Context.Service<{ TIMEOUT: number }>("Timeout")
* const Host = Context.Service<{ HOST: string }>("Host")
*
* const firstContext = Context.make(Port, { PORT: 8080 })
* const secondContext = Context.make(Timeout, { TIMEOUT: 5000 })
* const thirdContext = Context.make(Host, { HOST: "localhost" })
*
* const context = Context.mergeAll(
*   firstContext,
*   secondContext,
*   thirdContext
* )
*
* context.mapUnsafe.size // => 3
* ```
*
* @see {@link merge} for merging two contexts
*
* @stability stable
* @category combining
* @since 3.12.0
*/
const mergeAll$1 = (...ctxs) => {
	const map = /* @__PURE__ */ new Map();
	for (let i = 0; i < ctxs.length; i++) ctxs[i].mapUnsafe.forEach((value, key) => {
		map.set(key, value);
	});
	return makeUnsafe$9(map);
};
/**
* Creates a context key with a default value.
*
* **When to use**
*
* Use when you need to define a context key with a lazily computed default
* value.
*
* **Details**
*
* `Context.Reference` allows you to create a key that can hold a value. You
* can provide a default value for the service, which will automatically be used
* when the context is accessed, or override it with a custom implementation
* when needed. The default value is computed lazily and cached on the
* reference.
*
* **Example** (Creating references with default values)
*
* ```ts import.meta.vitest
* import { Context } from "effect"
*
* // Create a reference with a default value
* const messages: Array<string> = []
* const LoggerRef = Context.Reference("Logger", {
*   defaultValue: () => ({ log: (msg: string) => messages.push(`Default: ${msg}`) })
* })
*
* // The reference provides the default value when accessed from an empty context
* const context = Context.empty()
* const logger = Context.get(context, LoggerRef)
*
* // You can also override the default value
* const customContext = Context.make(LoggerRef, {
*   log: (msg: string) => messages.push(`Custom: ${msg}`)
* })
* const customLogger = Context.get(customContext, LoggerRef)
* logger.log("default")
* customLogger.log("message")
* messages // => ["Default: default", "Custom: message"]
* ```
*
* @see {@link Service} for required services without default values
*
* @stability stable
* @category services
* @since 3.11.0
*/
const Reference = Service;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/array.js
/**
* @since 2.0.0
*/
/** @internal */
const isArrayNonEmpty$1 = (self) => self.length > 0;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/count.js
/**
* Normalizes a collection count to a non-negative integer. `NaN` and
* non-positive values become `0`; positive infinity is preserved.
*
* @internal
*/
const normalize$1 = (n) => n > 0 ? Math.floor(n) : 0;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Result.js
/**
* Creates a `Result` holding a `Success` value.
*
* **Details**
*
* - Use when you have a value and want to lift it into the `Result` type
* - The error type `E` defaults to `never`
*
* **Example** (Wrapping a value)
*
* ```ts import.meta.vitest
* import { Result } from "effect"
*
* Result.succeed(42) // => Result.succeed(42)
* ```
*
* @see {@link fail} to create a Failure
* @see {@link void_ void} for a pre-built `Success<void>`
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const succeed$6 = succeed$7;
/**
* Creates a `Result` holding a `Failure` value.
*
* **When to use**
*
* Use to represent a failed `Result` with a typed failure value.
*
* **Details**
*
* - The success type `A` defaults to `never`
*
* **Example** (Creating a failure)
*
* ```ts import.meta.vitest
* import { Result } from "effect"
*
* Result.fail("Something went wrong") // => Result.fail("Something went wrong")
* ```
*
* @see {@link succeed} to create a Success
* @see {@link mapError} to transform the error
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const fail$6 = fail$7;
/**
* Checks whether a `Result` is a `Failure`.
*
* **When to use**
*
* Use to narrow a known `Result` to the `Failure` variant.
*
* **Details**
*
* - Acts as a TypeScript type guard, narrowing to `Failure<A, E>`
* - After narrowing, you can access `.failure` to read the error value
*
* **Example** (Narrowing to failure)
*
* ```ts import.meta.vitest
* import { Result } from "effect"
*
* const result = Result.fail("oops")
*
* if (Result.isFailure(result)) {
*   result.failure // => "oops"
* }
* ```
*
* @see {@link isSuccess} for the opposite check
* @see {@link isResult} to check if a value is any Result
*
* @stability stable
* @category guards
* @since 4.0.0
*/
const isFailure$1 = isFailure$2;
/**
* Checks whether a `Result` is a `Success`.
*
* **When to use**
*
* Use to narrow a known `Result` to the `Success` variant.
*
* **Details**
*
* - Acts as a TypeScript type guard, narrowing to `Success<A, E>`
* - After narrowing, you can access `.success` to read the value
*
* **Example** (Narrowing to success)
*
* ```ts import.meta.vitest
* import { Result } from "effect"
*
* const result = Result.succeed(42)
*
* if (Result.isSuccess(result)) {
*   result.success // => 42
* }
* ```
*
* @see {@link isFailure} for the opposite check
* @see {@link isResult} to check if a value is any Result
*
* @stability stable
* @category guards
* @since 4.0.0
*/
const isSuccess$1 = isSuccess$2;
/**
* Transforms the failure channel of a `Result`, leaving the success channel unchanged.
*
* **When to use**
*
* Use to transform only the failure channel while preserving success values.
*
* **Details**
*
* - If the result is a `Failure`, applies `f` to the error and returns a new `Failure`
* - If the result is a `Success`, returns it as-is
*
* **Example** (Adding context to an error)
*
* ```ts import.meta.vitest
* import { pipe, Result } from "effect"
*
* pipe(
*   Result.fail("not found"),
*   Result.mapError((e) => `Error: ${e}`)
* ) // => Result.fail("Error: not found")
* ```
*
* @see {@link map} to transform only the success value
* @see {@link mapBoth} to transform both channels
*
* @stability stable
* @category mapping
* @since 4.0.0
*/
const mapError$2 = /*#__PURE__*/ dual(2, (self, f) => isFailure$1(self) ? fail$6(f(self.failure)) : self);
/**
* Transforms the success channel of a `Result`, leaving the failure channel unchanged.
*
* **When to use**
*
* Use to apply a transformation to the success value of a `Result` while
* preserving any existing failure.
*
* **Details**
*
* - If the result is a `Success`, applies `f` to the value and returns a new `Success`
* - If the result is a `Failure`, returns it as-is
* - Use {@link flatMap} if `f` returns a `Result` (to avoid nested Results)
*
* **Example** (Doubling the success value)
*
* ```ts import.meta.vitest
* import { pipe, Result } from "effect"
*
* pipe(
*   Result.succeed(3),
*   Result.map((n) => n * 2)
* ) // => Result.succeed(6)
* ```
*
* @see {@link mapError} to transform only the error value
* @see {@link mapBoth} to transform both channels
* @see {@link flatMap} when `f` returns a `Result`
*
* @stability stable
* @category mapping
* @since 2.0.0
*/
const map$8 = /*#__PURE__*/ dual(2, (self, f) => isSuccess$1(self) ? succeed$6(f(self.success)) : self);
/**
* Folds a `Result` into a single value by applying one of two functions.
*
* **When to use**
*
* Use when a `Result`'s success and failure branches should be collapsed into
* one plain output type.
*
* **Details**
*
* - Applies `onSuccess` if the result is a `Success`
* - Applies `onFailure` if the result is a `Failure`
* - Both branches must return the same type (or a common supertype)
*
* **Example** (Folding to a string)
*
* ```ts import.meta.vitest
* import { pipe, Result } from "effect"
*
* const format = Result.match({
*   onSuccess: (n: number) => `Got ${n}`,
*   onFailure: (e: string) => `Err: ${e}`
* })
*
* format(Result.succeed(42)) // => "Got 42"
*
* format(Result.fail("timeout")) // => "Err: timeout"
* ```
*
* @see {@link merge} to extract `A | E` without mapping
* @see {@link getOrElse} to unwrap only the success with a fallback
*
* @stability stable
* @category pattern matching
* @since 2.0.0
*/
const match$2 = /*#__PURE__*/ dual(2, (self, { onFailure, onSuccess }) => isFailure$1(self) ? onFailure(self.failure) : onSuccess(self.success));
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Iterable.js
/**
* Gets the first element of an `Iterable` without returning an `Option`.
*
* **When to use**
*
* Use when the `Iterable` is known to be non-empty and direct access to the
* first element is preferred over handling `Option.none`.
*
* **Gotchas**
*
* Throws if the `Iterable` is empty.
*
* **Example** (Getting the first element unsafely)
*
* ```ts import.meta.vitest
* import { Iterable } from "effect"
*
* const numbers = [1, 2, 3]
* Iterable.headUnsafe(numbers) // => 1
*
* const letters = "hello"
* Iterable.headUnsafe(letters) // => "h"
*
* // Iterable.headUnsafe(Iterable.empty<number>())
* // throws Error: "headUnsafe: empty iterable"
*
* // Use only when you're certain the iterable is non-empty
* const nonEmpty = Iterable.range(1, 10)
* Iterable.headUnsafe(nonEmpty) // => 1
* ```
*
* @stability stable
* @category getters
* @since 4.0.0
*/
const headUnsafe = (self) => {
	const result = self[Symbol.iterator]().next();
	if (result.done) throw new Error("headUnsafe: empty iterable");
	return result.value;
};
const constEmpty = { [Symbol.iterator]() {
	return constEmptyIterator;
} };
const constEmptyIterator = { next() {
	return {
		done: true,
		value: void 0
	};
} };
/**
* Creates an empty iterable that yields no elements.
*
* **When to use**
*
* Use when you need an empty iterable as a typed "no data" value or a base
* case for iterable operations.
*
* **Example** (Creating an empty iterable)
*
* ```ts import.meta.vitest
* import { Iterable } from "effect"
*
* Array.from(Iterable.empty<string>()) // => []
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const empty$7 = () => constEmpty;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Array.js
/**
* Exposes the global array constructor.
*
* **When to use**
*
* Use to access native JavaScript array constructor methods such as `isArray`
* or `from` from the Effect module namespace.
*
* **Example** (Accessing the Array constructor)
*
* ```ts import.meta.vitest
* import { Array } from "effect"
*
* Array.Array === globalThis.Array // => true
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Array$1 = globalThis.Array;
/**
* Converts an `Iterable` to an `Array`.
*
* **When to use**
*
* Use to convert any `Iterable` (Set, Generator, etc.) into an array.
*
* **Details**
*
* If the input is already an array, this returns it by reference without
* copying. Otherwise, it creates a new array from the iterable. Use `copy` if
* you need a fresh array even when the input is already an array.
*
* **Example** (Converting a Set to an array)
*
* ```ts import.meta.vitest
* import { Array } from "effect"
*
* Array.fromIterable(new Set([1, 2, 3])) // => [1, 2, 3]
* ```
*
* @see {@link ensure} — wrap a single value or return an existing array
* @see {@link copy} — create a shallow copy of an array
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const fromIterable$1 = (collection) => Array$1.isArray(collection) ? collection : Array$1.from(collection);
/**
* Adds a single element to the end of an iterable, returning a `NonEmptyArray`.
*
* **When to use**
*
* Use when you need to guarantee a non-empty result after adding a required
* trailing value.
*
* **Example** (Appending an element)
*
* ```ts import.meta.vitest
* import { Array } from "effect"
*
* Array.append([1, 2, 3], 4) // => [1, 2, 3, 4]
* ```
*
* @see {@link prepend} — add to the front
* @see {@link appendAll} — append multiple elements
*
* @stability stable
* @category combining
* @since 2.0.0
*/
const append$1 = /*#__PURE__*/ dual(2, (self, last) => [...self, last]);
Array$1.isArray;
/**
* Checks whether a mutable `Array` is non-empty, narrowing the type to
* `NonEmptyArray`.
*
* **When to use**
*
* Use when you need the narrowed value to remain a mutable `Array` after proving
* it has at least one element.
*
* **Example** (Checking for a non-empty array)
*
* ```ts import.meta.vitest
* import { Array } from "effect"
*
* Array.isArrayNonEmpty([]) // => false
* Array.isArrayNonEmpty([1, 2, 3]) // => true
* ```
*
* @see {@link isReadonlyArrayNonEmpty} — readonly variant
* @see {@link isArrayEmpty} — opposite check
*
* @stability stable
* @category guards
* @since 4.0.0
*/
const isArrayNonEmpty = isArrayNonEmpty$1;
/**
* Checks whether a `ReadonlyArray` is non-empty, narrowing the type to
* `NonEmptyReadonlyArray`.
*
* **When to use**
*
* Use when you need to prove a readonly array has at least one element without
* requiring mutable array methods afterward.
*
* **Example** (Checking for a non-empty readonly array)
*
* ```ts import.meta.vitest
* import { Array } from "effect"
*
* Array.isReadonlyArrayNonEmpty([]) // => false
* Array.isReadonlyArrayNonEmpty([1, 2, 3]) // => true
* ```
*
* @see {@link isArrayNonEmpty} — mutable variant
* @see {@link isReadonlyArrayEmpty} — opposite check
*
* @stability stable
* @category guards
* @since 4.0.0
*/
const isReadonlyArrayNonEmpty = isArrayNonEmpty$1;
/**
* Checks whether a string represents a JavaScript array index: a non-negative
* integer below `2 ** 32 - 1`, written without leading zeroes, a sign, or
* exponent notation.
*
* @internal
*/
function isCanonicalArrayIndex(key) {
	const index = Number(key);
	return String(index) === key && Number.isInteger(index) && index >= 0 && index < 2 ** 32 - 1;
}
/** @internal */
function isOutOfBounds(i, as) {
	return !Number.isFinite(i) || i < 0 || i >= as.length;
}
/**
* Reads an element at the given index, throwing if the index is out of bounds.
*
* **When to use**
*
* Use to read an array element at a known valid index when out-of-bounds would
* be a programming error.
*
* **Details**
*
* Throws an `Error` with the message `"Index out of bounds: <i>"`. Prefer
* `get` for safe access.
*
* **Example** (Accessing indexes unsafely)
*
* ```ts import.meta.vitest
* import { Array } from "effect"
*
* Array.getUnsafe([1, 2, 3], 1) // => 2
* // Array.getUnsafe([1, 2, 3], 10) // throws Error
* ```
*
* @see {@link get} — safe version returning `Option`
*
* @stability stable
* @category unsafe
* @since 4.0.0
*/
const getUnsafe = /*#__PURE__*/ dual(2, (self, index) => {
	const i = Math.floor(index);
	if (isOutOfBounds(i, self)) throw new Error(`Index out of bounds: ${i}`);
	return self[i];
});
/**
* Creates an empty array.
*
* **When to use**
*
* Use to create a typed empty array without allocating placeholder elements.
*
* **Example** (Creating an empty array)
*
* ```ts import.meta.vitest
* import { Array } from "effect"
*
* Array.empty<number>() // => []
* ```
*
* @see {@link of} — create a single-element array
* @see {@link make} — create from multiple values
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const empty$6 = () => [];
/**
* Wraps a single value in a `NonEmptyArray`.
*
* **Example** (Creating a single-element array)
*
* ```ts import.meta.vitest
* import { Array } from "effect"
*
* Array.of(1) // => [1]
* ```
*
* @see {@link make} — create from multiple values
* @see {@link empty} — create an empty array
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const of = (a) => [a];
/**
* Transforms each element using a function, returning a new array.
*
* **When to use**
*
* Use to transform each element independently while preserving the array shape.
*
* **Details**
*
* The function receives `(element, index)`. The return type preserves
* `NonEmptyArray`.
*
* **Example** (Doubling values)
*
* ```ts import.meta.vitest
* import { Array } from "effect"
*
* Array.map([1, 2, 3], (x) => x * 2) // => [2, 4, 6]
* ```
*
* @see {@link flatMap} — map and flatten
*
* @stability stable
* @category mapping
* @since 2.0.0
*/
const map$6 = /*#__PURE__*/ dual(2, (self, f) => self.map(f));
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Duration.js
const TypeId$29 = "~effect/Duration";
const bigint0$3 = /*#__PURE__*/ BigInt(0);
const bigint1$2 = /*#__PURE__*/ BigInt(1);
const bigint2 = /*#__PURE__*/ BigInt(2);
const bigint10$1 = /*#__PURE__*/ BigInt(10);
const bigint1e3 = /*#__PURE__*/ BigInt(1e3);
const roundTiesAwayFromZero = (input) => BigInt(Math.sign(input) * Math.round(Math.abs(input)));
const roundMillisToNanos = (millis) => roundTiesAwayFromZero(millis * 1e6);
const fromNanosNumber = (nanos) => make$26(Number.isFinite(nanos) ? roundTiesAwayFromZero(nanos) : nanos);
const parseNanos = (input, scale) => {
	const decimalIndex = input.indexOf(".");
	if (decimalIndex === -1) return BigInt(input) * scale;
	const isNegative = input[0] === "-";
	const fractional = input.slice(decimalIndex + 1);
	const fractionalScale = bigint10$1 ** BigInt(fractional.length);
	const scaled = (BigInt(input.slice(isNegative ? 1 : 0, decimalIndex)) * fractionalScale + BigInt(fractional)) * scale;
	return divideTiesAwayFromZero(isNegative ? -scaled : scaled, fractionalScale);
};
const divideTiesAwayFromZero = (numerator, denominator) => {
	const absolute = numerator < bigint0$3 ? -numerator : numerator;
	const rounded = absolute / denominator + (absolute % denominator * bigint2 >= denominator ? bigint1$2 : bigint0$3);
	return numerator < bigint0$3 ? -rounded : rounded;
};
const DURATION_REGEXP = /^(-?\d+(?:\.\d+)?)\s+(nanos?|micros?|millis?|seconds?|minutes?|hours?|days?|weeks?)$/;
/**
* Decodes a `Duration.Input` into a `Duration`.
*
* **When to use**
*
* Use when the input has already been validated or comes from a trusted source
* and throwing is acceptable for invalid duration syntax.
*
* **Gotchas**
*
* If the input is not a valid `Duration.Input`, it throws an error.
*
* **Example** (Decoding duration inputs)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.fromInputUnsafe(1000) // => Duration.millis(1000)
* Duration.fromInputUnsafe("5 seconds") // => Duration.seconds(5)
* Duration.fromInputUnsafe("Infinity") // => Duration.infinity
* Duration.fromInputUnsafe([2, 500_000_000]) // => Duration.nanos(2_500_000_000n)
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const fromInputUnsafe$1 = (input) => {
	switch (typeof input) {
		case "number": return millis(input);
		case "bigint": return nanos(input);
		case "string": {
			if (input === "Infinity") return infinity;
			if (input === "-Infinity") return negativeInfinity;
			const match = DURATION_REGEXP.exec(input);
			if (!match) break;
			const [_, valueStr, unit] = match;
			if (unit === "nano" || unit === "nanos") return nanos(parseNanos(valueStr, bigint1$2));
			if (unit === "micro" || unit === "micros") return nanos(parseNanos(valueStr, bigint1e3));
			const value = Number(valueStr);
			switch (unit) {
				case "milli":
				case "millis": return millis(value);
				case "second":
				case "seconds": return seconds(value);
				case "minute":
				case "minutes": return minutes(value);
				case "hour":
				case "hours": return hours(value);
				case "day":
				case "days": return days(value);
				case "week":
				case "weeks": return weeks(value);
			}
			break;
		}
		case "object": {
			if (input === null) break;
			if (TypeId$29 in input) return input;
			if (Array.isArray(input)) {
				if (input.length !== 2 || !input.every(isNumber)) return invalid$3(input);
				if (Number.isNaN(input[0]) || Number.isNaN(input[1])) return zero$1;
				if (input[0] === -Infinity || input[1] === -Infinity) return negativeInfinity;
				if (input[0] === Infinity || input[1] === Infinity) return infinity;
				return fromNanosNumber(input[0] * 1e9 + input[1]);
			}
			const obj = input;
			let millis = 0;
			if (obj.weeks) millis += obj.weeks * 6048e5;
			if (obj.days) millis += obj.days * 864e5;
			if (obj.hours) millis += obj.hours * 36e5;
			if (obj.minutes) millis += obj.minutes * 6e4;
			if (obj.seconds) millis += obj.seconds * 1e3;
			if (obj.milliseconds) millis += obj.milliseconds;
			if (!obj.microseconds && !obj.nanoseconds) return make$26(millis);
			return fromNanosNumber(millis * 1e6 + (obj.microseconds ?? 0) * 1e3 + (obj.nanoseconds ?? 0));
		}
	}
	return invalid$3(input);
};
const invalid$3 = (input) => {
	throw new Error(`Invalid Input: ${input}`);
};
const zeroDurationValue = {
	_tag: "Millis",
	millis: 0
};
const infinityDurationValue = { _tag: "Infinity" };
const negativeInfinityDurationValue = { _tag: "NegativeInfinity" };
const DurationProto = {
	[TypeId$29]: TypeId$29,
	[symbol$1]() {
		switch (this.value._tag) {
			case "Millis": {
				const nanos = this.value.millis * 1e6;
				return Number.isFinite(nanos) ? hash(roundTiesAwayFromZero(nanos)) : number$1(this.value.millis);
			}
			case "Nanos": return hash(this.value.nanos);
			default: return structure(this.value);
		}
	},
	[symbol](that) {
		return isDuration(that) && equals(this, that);
	},
	toString() {
		switch (this.value._tag) {
			case "Infinity": return "Infinity";
			case "NegativeInfinity": return "-Infinity";
			case "Nanos": return `${this.value.nanos} nanos`;
			case "Millis": return `${this.value.millis} millis`;
		}
	},
	toJSON() {
		switch (this.value._tag) {
			case "Millis": return {
				_id: "Duration",
				_tag: "Millis",
				millis: this.value.millis
			};
			case "Nanos": return {
				_id: "Duration",
				_tag: "Nanos",
				nanos: String(this.value.nanos)
			};
			case "Infinity": return {
				_id: "Duration",
				_tag: "Infinity"
			};
			case "NegativeInfinity": return {
				_id: "Duration",
				_tag: "NegativeInfinity"
			};
		}
	},
	[NodeInspectSymbol]() {
		return this.toJSON();
	},
	pipe() {
		return pipeArguments(this, arguments);
	}
};
const make$26 = (input) => {
	const duration = Object.create(DurationProto);
	if (typeof input === "number") {
		if (isNaN(input) || input === 0 || Object.is(input, -0)) duration.value = zeroDurationValue;
		else if (!Number.isFinite(input)) duration.value = input > 0 ? infinityDurationValue : negativeInfinityDurationValue;
		else if (!Number.isInteger(input)) duration.value = {
			_tag: "Nanos",
			nanos: roundMillisToNanos(input)
		};
		else duration.value = {
			_tag: "Millis",
			millis: input
		};
	} else if (input === bigint0$3) duration.value = zeroDurationValue;
	else duration.value = {
		_tag: "Nanos",
		nanos: input
	};
	return duration;
};
/**
* Checks whether a value is a Duration.
*
* **Example** (Checking for durations)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.isDuration(Duration.seconds(1)) // => true
* Duration.isDuration(1000) // => false
* ```
*
* @stability stable
* @category guards
* @since 2.0.0
*/
const isDuration = (u) => hasProperty(u, TypeId$29);
/**
* A Duration representing zero time.
*
* **Example** (Referencing the zero duration)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.toMillis(Duration.zero) // => 0
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const zero$1 = /*#__PURE__*/ make$26(0);
/**
* A Duration representing infinite time.
*
* **Example** (Referencing infinite duration)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.toMillis(Duration.infinity) // => Infinity
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const infinity = /*#__PURE__*/ make$26(Infinity);
/**
* A Duration representing negative infinite time.
*
* **Example** (Referencing negative infinite duration)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.toMillis(Duration.negativeInfinity) // => -Infinity
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const negativeInfinity = /*#__PURE__*/ make$26(-Infinity);
/**
* Creates a Duration from nanoseconds.
*
* **Example** (Creating durations from nanoseconds)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.nanos(500_000_000n) // => Duration.nanos(500_000_000n)
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const nanos = (nanos) => make$26(nanos);
/**
* Creates a Duration from milliseconds.
*
* **Example** (Creating durations from milliseconds)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.toMillis(Duration.millis(1000)) // => 1000
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const millis = (millis) => make$26(millis);
/**
* Creates a Duration from seconds.
*
* **Example** (Creating durations from seconds)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.toMillis(Duration.seconds(30)) // => 30_000
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const seconds = (seconds) => make$26(seconds * 1e3);
/**
* Creates a Duration from minutes.
*
* **Example** (Creating durations from minutes)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.toMillis(Duration.minutes(5)) // => 300_000
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const minutes = (minutes) => make$26(minutes * 6e4);
/**
* Creates a Duration from hours.
*
* **Example** (Creating durations from hours)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.toMillis(Duration.hours(2)) // => 7_200_000
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const hours = (hours) => make$26(hours * 36e5);
/**
* Creates a Duration from days.
*
* **Example** (Creating durations from days)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.toMillis(Duration.days(1)) // => 86_400_000
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const days = (days) => make$26(days * 864e5);
/**
* Creates a Duration from weeks.
*
* **Example** (Creating durations from weeks)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.toMillis(Duration.weeks(1)) // => 604_800_000
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const weeks = (weeks) => make$26(weeks * 6048e5);
/**
* Converts a Duration to milliseconds.
*
* **Example** (Converting durations to milliseconds)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.toMillis(Duration.seconds(5)) // => 5000
* Duration.toMillis(Duration.minutes(2)) // => 120_000
* ```
*
* @stability stable
* @category getters
* @since 2.0.0
*/
const toMillis = (self) => match$1(fromInputUnsafe$1(self), {
	onMillis: identity,
	onNanos: (nanos) => Number(nanos) / 1e6,
	onInfinity: () => Infinity,
	onNegativeInfinity: () => -Infinity
});
/**
* Converts a Duration to seconds.
*
* **Example** (Converting durations to seconds)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.toSeconds(Duration.millis(5000)) // => 5
* Duration.toSeconds(Duration.minutes(2)) // => 120
* ```
*
* @stability stable
* @category getters
* @since 2.0.0
*/
const toSeconds = (self) => match$1(fromInputUnsafe$1(self), {
	onMillis: (millis) => millis / 1e3,
	onNanos: (nanos) => Number(nanos) / 1e9,
	onInfinity: () => Infinity,
	onNegativeInfinity: () => -Infinity
});
/**
* Gets the duration in nanoseconds as a bigint.
*
* **When to use**
*
* Use when the duration is known to be finite and you need the nanosecond value
* as a `bigint`.
*
* **Details**
*
* Millisecond-backed fractional durations are rounded to the nearest
* nanosecond, with ties away from zero.
*
* **Gotchas**
*
* If the duration is infinite, it throws an error.
*
* **Example** (Reading nanoseconds unsafely)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.toNanosUnsafe(Duration.seconds(2)) // => 2_000_000_000n
*
* // Duration.toNanosUnsafe(Duration.infinity)
* // throws Error: "Cannot convert infinite duration to nanos"
* ```
*
* @stability stable
* @category getters
* @since 4.0.0
*/
const toNanosUnsafe = (input) => {
	const self = fromInputUnsafe$1(input);
	switch (self.value._tag) {
		case "Infinity":
		case "NegativeInfinity": throw new Error("Cannot convert infinite duration to nanos");
		case "Nanos": return self.value.nanos;
		case "Millis": return roundMillisToNanos(self.value.millis);
	}
};
/**
* Pattern matches on the representation of a `Duration`.
*
* **Details**
*
* Provide handlers for millisecond-backed values, nanosecond-backed values,
* and positive infinity. Use `onNegativeInfinity` to handle negative infinity
* separately; otherwise negative infinity is handled by `onInfinity`.
*
* **Example** (Pattern matching on duration representations)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.match(Duration.seconds(5), {
*   onMillis: (millis) => `${millis} milliseconds`,
*   onNanos: (nanos) => `${nanos} nanoseconds`,
*   onInfinity: () => "infinite"
* }) // => "5000 milliseconds"
* ```
*
* @stability stable
* @category pattern matching
* @since 2.0.0
*/
const match$1 = /*#__PURE__*/ dual(2, (self, options) => {
	switch (self.value._tag) {
		case "Millis": return options.onMillis(self.value.millis);
		case "Nanos": return options.onNanos(self.value.nanos);
		case "Infinity": return options.onInfinity();
		case "NegativeInfinity": return (options.onNegativeInfinity ?? options.onInfinity)();
	}
});
/**
* Pattern matches on two `Duration`s, providing handlers that receive both values.
*
* **Example** (Pattern matching on duration pairs)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.matchPair(Duration.seconds(3), Duration.seconds(2), {
*   onMillis: (a, b) => a + b,
*   onNanos: (a, b) => Number(a + b),
*   onInfinity: () => Infinity
* }) // => 5000
* ```
*
* @stability stable
* @category pattern matching
* @since 4.0.0
*/
const matchPair = /*#__PURE__*/ dual(3, (self, that, options) => {
	if (self.value._tag === "Infinity" || self.value._tag === "NegativeInfinity" || that.value._tag === "Infinity" || that.value._tag === "NegativeInfinity") return options.onInfinity(self, that);
	if (self.value._tag === "Millis") return that.value._tag === "Millis" ? options.onMillis(self.value.millis, that.value.millis) : options.onNanos(toNanosUnsafe(self), that.value.nanos);
	else return options.onNanos(self.value.nanos, toNanosUnsafe(that));
});
/**
* Provides an `Equivalence` instance for comparing `Duration` values.
*
* **Example** (Comparing durations for equivalence)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.Equivalence(Duration.seconds(5), Duration.millis(5000)) // => true
* ```
*
* @stability stable
* @category instances
* @since 2.0.0
*/
const Equivalence$1 = (self, that) => matchPair(self, that, {
	onMillis: (self, that) => self === that,
	onNanos: (self, that) => self === that,
	onInfinity: (self, that) => self.value._tag === that.value._tag
});
/**
* Checks whether two Durations are equal.
*
* **Example** (Checking duration equality)
*
* ```ts import.meta.vitest
* import { Duration } from "effect"
*
* Duration.equals(Duration.seconds(5), Duration.millis(5000)) // => true
* ```
*
* @stability stable
* @category predicates
* @since 2.0.0
*/
const equals = /*#__PURE__*/ dual(2, (self, that) => Equivalence$1(self, that));
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Filter.js
/**
* Converts a Filter into a predicate function.
*
* **When to use**
*
* Use to reuse a `Filter` with APIs that accept only boolean predicates when
* the pass and fail payloads are not needed.
*
* @see {@link toOption} for keeping passed values and discarding failure values
* @see {@link toResult} for preserving both pass and failure values
*
* @stability stable
* @category converting
* @since 4.0.0
*/
const toPredicate = (self) => (input) => !isFailure$1(self(input));
/**
* Creates a `Filter` that passes inputs whose `has(key)` method returns
* `true` for the specified key.
*
* **When to use**
*
* Use to keep inputs that expose a `has` method, such as `Set` or `Map`, when
* they contain a required key.
*
* @see {@link fromPredicate} for custom predicate filters or inputs without a
* `has` method
* @see {@link Predicate.hasProperty} for guarding property presence instead of
* calling an input's `has` method
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const has$3 = (key) => (input) => input.has(key) ? succeed$6(input) : fail$6(input);
/**
* Composes two filters sequentially, feeding the output of the first into the second.
*
* **Example** (Composing filters)
*
* ```ts import.meta.vitest
* import { Filter, Result } from "effect"
*
* const stringFilter = Filter.string
* const nonEmptyUpper = Filter.make((s: string) =>
*   s.length > 0 ? Result.succeed(s.toUpperCase()) : Result.fail(s)
* )
*
* const stringToUpper = Filter.compose(stringFilter, nonEmptyUpper)
* stringToUpper("hello") // => Result.succeed("HELLO")
* ```
*
* @stability stable
* @category combinators
* @since 4.0.0
*/
const compose = /*#__PURE__*/ dual(2, (left, right) => (input) => {
	const leftOut = left(input);
	if (isFailure$1(leftOut)) return leftOut;
	return right(leftOut.success);
});
/**
* Converts a `Filter` into a function that returns `Some` for passed values
* and `None` for filtered-out values.
*
* **When to use**
*
* Use when adapting a `Filter` to `Option`-based code where passed values
* become `Some` and filtered-out inputs become `None`.
*
* @see {@link toResult} for keeping the filter failure value
* @see {@link toPredicate} for plain boolean pass/fail checks
*
* @stability stable
* @category converting
* @since 4.0.0
*/
const toOption$1 = (self) => (input) => {
	const result = self(input);
	return isFailure$1(result) ? none() : some(result.success);
};
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Scheduler.js
/**
* Controls how runnable Effect fiber tasks are dispatched.
*
* A scheduler decides how tasks are queued, when queued tasks run, and when a
* fiber should pause so other work can continue. This module includes the
* scheduler service reference, the default `MixedScheduler`, dispatcher types
* for queued tasks, and references for tuning or disabling automatic scheduler
* yields.
*
* @stability stable
* @since 2.0.0
*/
/**
* Context reference for the scheduler used by the Effect runtime.
*
* **When to use**
*
* Use when you need to replace scheduling behavior globally in tests or runtime
* setup, such as forcing deterministic task dispatch.
*
* **Details**
*
* The default value creates a `MixedScheduler`. Provide this service to
* customize execution mode, task dispatching, or yield behavior.
*
* @stability stable
* @category services
* @since 2.0.0
*/
const Scheduler = /*#__PURE__*/ Reference("effect/Scheduler", {
	fiberCached: true,
	defaultValue: () => new MixedScheduler()
});
const setMicrotask = (f) => {
	let cancelled = false;
	Promise.resolve().then(() => {
		if (!cancelled) f();
	});
	return () => {
		cancelled = true;
	};
};
const setTimer = "setImmediate" in globalThis ? (f) => {
	const timer = globalThis.setImmediate(f);
	return () => globalThis.clearImmediate(timer);
} : (f) => {
	const timer = setTimeout(f, 0);
	return () => clearTimeout(timer);
};
const setImmediate = (f) => {
	try {
		return setTimer(f);
	} catch {
		return setMicrotask(f);
	}
};
var PriorityBuckets = class {
	buckets = [];
	scheduleTask(task, priority) {
		const buckets = this.buckets;
		const len = buckets.length;
		let bucket;
		let index = 0;
		for (; index < len; index++) {
			if (buckets[index][0] > priority) break;
			bucket = buckets[index];
		}
		if (bucket && bucket[0] === priority) bucket[1].push(task);
		else if (index === len) buckets.push([priority, [task]]);
		else buckets.splice(index, 0, [priority, [task]]);
	}
	drain() {
		const buckets = this.buckets;
		this.buckets = [];
		return buckets;
	}
};
/**
* Provides a scheduler implementation that batches queued tasks and dispatches them by
* priority.
*
* **When to use**
*
* Use when you need the default runtime scheduler directly, including a
* scheduler that batches queued work by priority and preserves FIFO order within
* each priority.
*
* **Details**
*
* `MixedScheduler` supports synchronous and asynchronous execution modes, uses
* operation counts to decide when fibers should yield, and is the default
* scheduler implementation.
*
* @stability stable
* @category models
* @since 2.0.0
*/
var MixedScheduler = class {
	executionMode;
	setImmediate;
	constructor(executionMode = "async", setImmediateFn) {
		this.executionMode = executionMode;
		this.setImmediate = setImmediateFn ?? (executionMode === "sync" ? setMicrotask : setImmediate);
	}
	/**
	* Returns whether the fiber has reached its operation budget and should yield.
	*
	* **When to use**
	*
	* Use to decide whether a fiber should yield after consuming its current
	* operation budget.
	*
	* @since 2.0.0
	*/
	shouldYield(fiber) {
		return fiber.currentOpCount >= fiber.cache.maxOpsBeforeYield;
	}
	/**
	* Creates a dispatcher that schedules work through this scheduler.
	*
	* **When to use**
	*
	* Use when you need a standalone dispatcher from a scheduler instance, for
	* example in tests that enqueue tasks and then flush them deterministically.
	*
	* @since 4.0.0
	*/
	makeDispatcher() {
		return new MixedSchedulerDispatcher(this.setImmediate);
	}
};
var MixedSchedulerDispatcher = class {
	tasks = /*#__PURE__*/ new PriorityBuckets();
	running = void 0;
	setImmediate;
	constructor(setImmediateFn = setImmediate) {
		this.setImmediate = setImmediateFn;
	}
	/**
	* @since 2.0.0
	*/
	scheduleTask(task, priority) {
		this.tasks.scheduleTask(task, priority);
		if (this.running === void 0) this.running = this.setImmediate(this.afterScheduled);
	}
	/**
	* @since 2.0.0
	*/
	afterScheduled = () => {
		this.running = void 0;
		this.runTasks();
	};
	/**
	* @since 2.0.0
	*/
	runTasks() {
		const buckets = this.tasks.drain();
		for (let i = 0; i < buckets.length; i++) {
			const toRun = buckets[i][1];
			for (let j = 0; j < toRun.length; j++) toRun[j]();
		}
	}
	/**
	* @since 2.0.0
	*/
	flush() {
		while (this.tasks.buckets.length > 0) {
			if (this.running !== void 0) {
				this.running();
				this.running = void 0;
			}
			this.runTasks();
		}
	}
};
/**
* Context reference that controls the maximum number of operations a fiber
* can perform before yielding control back to the scheduler.
*
* **When to use**
*
* Use to tune scheduler fairness for CPU-bound fibers by changing the scheduler
* operation budget that triggers a yield.
*
* **Details**
*
* The default value is `2048` operations, which balances performance and
* fairness by helping prevent long-running fibers from monopolizing the
* execution thread.
*
* @see {@link PreventSchedulerYield} for bypassing scheduler yield checks entirely rather than tuning the operation budget
*
* @stability stable
* @category services
* @since 4.0.0
*/
const MaxOpsBeforeYield = /*#__PURE__*/ Reference("effect/Scheduler/MaxOpsBeforeYield", {
	fiberCached: true,
	defaultValue: () => 2048
});
/**
* Context reference that controls whether the runtime should bypass scheduler
* yield checks. When set to `true`, the fiber run loop won't call
* `Scheduler.shouldYield`.
*
* **When to use**
*
* Use to bypass scheduler yield checks for controlled runtime workloads where
* cooperative yielding should be disabled.
*
* **Gotchas**
*
* Setting this reference to `true` can let long-running fibers monopolize the
* JavaScript thread.
*
* @see {@link MaxOpsBeforeYield} for tuning yield frequency without disabling yield checks
* @see {@link Scheduler} for providing custom scheduler yield behavior
*
* @stability stable
* @category services
* @since 4.0.0
*/
const PreventSchedulerYield = /*#__PURE__*/ Reference("effect/Scheduler/PreventSchedulerYield", {
	fiberCached: true,
	defaultValue: () => false
});
/**
* Provides a base class for yieldable errors.
*
* **When to use**
*
* Use when you need yieldable errors that do **not** need tag-based
* discrimination.
*
* **Details**
*
* Extends `Cause.YieldableError`, so instances can be yielded inside
* `Effect.gen` to fail the enclosing effect. Fields are passed as a single
* object; when there are no fields the argument is optional. If a `message`
* field is provided, it becomes the error's `.message`.
*
* **Example** (Defining a yieldable error)
*
* ```ts import.meta.vitest
* import { Data, Effect, Exit } from "effect"
*
* class NetworkError extends Data.Error<{
*   readonly code: number
*   readonly message: string
* }> {}
*
* const program = Effect.gen(function*() {
*   return yield* new NetworkError({ code: 500, message: "timeout" })
* })
*
* Effect.runSync(Effect.exit(program)) // => Exit.fail(new NetworkError({ code: 500, message: "timeout" }))
* ```
*
* @see {@link TaggedError} — adds a `_tag` for `Effect.catchTag`
* @see {@link Class} — non-error data class
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const Error$1 = Error$2;
/**
* Creates a tagged error class with a `_tag` discriminator.
*
* **When to use**
*
* Use when you need domain errors with discriminated-union handling.
*
* **Details**
*
* Like {@link Error}, but instances also carry a `readonly _tag` property,
* enabling `Effect.catchTag` and `Effect.catchTags` for tag-based recovery.
* The `_tag` is excluded from the constructor argument. Yielding an instance
* inside `Effect.gen` fails the effect with this error.
*
* **Example** (Recovering by tag)
*
* ```ts import.meta.vitest
* import { Data, Effect } from "effect"
*
* class NotFound extends Data.TaggedError("NotFound")<{
*   readonly resource: string
* }> {}
*
* class Forbidden extends Data.TaggedError("Forbidden")<{
*   readonly reason: string
* }> {}
*
* const program = Effect.gen(function*() {
*   return yield* new NotFound({ resource: "/users/42" })
* })
*
* const recovered = program.pipe(
*   Effect.catchTag("NotFound", (e) =>
*     Effect.succeed(`missing: ${e.resource}`))
* )
*
* await Effect.runPromise(recovered) // => "missing: /users/42"
* ```
*
* @see {@link Error} — without a `_tag`
* @see {@link TaggedClass} — tagged class that is not an error
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const TaggedError = TaggedError$1;
/**
* Generates a random lowercase hexadecimal string, optimized for lengths that
* are multiples of 8.
*
* **Details**
*
* `length` is not validated. The function generates `length >>> 3` random
* 8-character words, so non-negative lengths below `2 ** 32` are rounded down
* to a multiple of 8 and other values follow JavaScript's unsigned 32-bit
* coercion rules.
*
* This function uses `Math.random()` and is not cryptographically secure. For
* security-sensitive values, use the `Crypto.Crypto` service's `randomBytes`
* method and encode the result with {@link encode}.
*
* @stability stable
* @category encoding
* @since 4.0.0
*/
const random = (length) => {
	switch (length) {
		case 16: return random16();
		case 32: return random32();
		default: {
			let result = "";
			for (let i = length >>> 3; i > 0; i--) result += random8();
			return result;
		}
	}
};
const hexCharCodes = /*#__PURE__*/ Uint8Array.from("0123456789abcdef", (c) => c.charCodeAt(0));
const randomWord = () => Math.random() * 4294967296 >>> 0;
const random8 = () => {
	const a = randomWord();
	return String.fromCharCode(hexCharCodes[a >>> 28], hexCharCodes[a >>> 24 & 15], hexCharCodes[a >>> 20 & 15], hexCharCodes[a >>> 16 & 15], hexCharCodes[a >>> 12 & 15], hexCharCodes[a >>> 8 & 15], hexCharCodes[a >>> 4 & 15], hexCharCodes[a & 15]);
};
const random16 = () => {
	const a = randomWord();
	const b = randomWord();
	return String.fromCharCode(hexCharCodes[a >>> 28], hexCharCodes[a >>> 24 & 15], hexCharCodes[a >>> 20 & 15], hexCharCodes[a >>> 16 & 15], hexCharCodes[a >>> 12 & 15], hexCharCodes[a >>> 8 & 15], hexCharCodes[a >>> 4 & 15], hexCharCodes[a & 15], hexCharCodes[b >>> 28], hexCharCodes[b >>> 24 & 15], hexCharCodes[b >>> 20 & 15], hexCharCodes[b >>> 16 & 15], hexCharCodes[b >>> 12 & 15], hexCharCodes[b >>> 8 & 15], hexCharCodes[b >>> 4 & 15], hexCharCodes[b & 15]);
};
const random32 = () => {
	const a = randomWord();
	const b = randomWord();
	const c = randomWord();
	const d = randomWord();
	return String.fromCharCode(hexCharCodes[a >>> 28], hexCharCodes[a >>> 24 & 15], hexCharCodes[a >>> 20 & 15], hexCharCodes[a >>> 16 & 15], hexCharCodes[a >>> 12 & 15], hexCharCodes[a >>> 8 & 15], hexCharCodes[a >>> 4 & 15], hexCharCodes[a & 15], hexCharCodes[b >>> 28], hexCharCodes[b >>> 24 & 15], hexCharCodes[b >>> 20 & 15], hexCharCodes[b >>> 16 & 15], hexCharCodes[b >>> 12 & 15], hexCharCodes[b >>> 8 & 15], hexCharCodes[b >>> 4 & 15], hexCharCodes[b & 15], hexCharCodes[c >>> 28], hexCharCodes[c >>> 24 & 15], hexCharCodes[c >>> 20 & 15], hexCharCodes[c >>> 16 & 15], hexCharCodes[c >>> 12 & 15], hexCharCodes[c >>> 8 & 15], hexCharCodes[c >>> 4 & 15], hexCharCodes[c & 15], hexCharCodes[d >>> 28], hexCharCodes[d >>> 24 & 15], hexCharCodes[d >>> 20 & 15], hexCharCodes[d >>> 16 & 15], hexCharCodes[d >>> 12 & 15], hexCharCodes[d >>> 8 & 15], hexCharCodes[d >>> 4 & 15], hexCharCodes[d & 15]);
};
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Tracer.js
/**
* Defines the low-level tracing model used by Effect.
*
* A span records the lifetime of an operation, including its name, parent,
* attributes, links, annotations, sampling decision, kind, and completion
* status. The module also defines the tracer service, parent-span context,
* external span support, trace propagation settings, and the default in-memory
* span implementation.
*
* @stability stable
* @since 2.0.0
*/
/**
* Defines the string key for the parent-span context service.
*
* **When to use**
*
* Use when you need the raw context key for parent span lookup in lower-level
* tracing code.
*
* **Example** (Reading the parent span key)
*
* ```ts import.meta.vitest
* import { Tracer } from "effect"
*
* // The key used to identify parent spans in the context
* Tracer.ParentSpanKey // => "effect/Tracer/ParentSpan"
* ```
*
* @stability stable
* @category constants
* @since 4.0.0
*/
const ParentSpanKey = "effect/Tracer/ParentSpan";
/**
* Context service containing the `Span` or `ExternalSpan` to use as the parent
* of newly-created child spans.
*
* **Example** (Accessing the parent span)
*
* ```ts import.meta.vitest
* import { Effect, Tracer } from "effect"
*
* // Access the parent span from the context
* const program = Effect.gen(function*() {
*   const parentSpan = yield* Effect.service(Tracer.ParentSpan)
*   return parentSpan.spanId
* })
*
* const parent = Tracer.externalSpan({ spanId: "span-123", traceId: "trace-456" })
* await Effect.runPromise(Effect.provideService(program, Tracer.ParentSpan, parent)) // => "span-123"
* ```
*
* @stability stable
* @category services
* @since 2.0.0
*/
var ParentSpan = class extends (/*#__PURE__*/ Service()(ParentSpanKey, { fiberCached: true })) {};
/**
* Creates a `Tracer` value from a tracer implementation object.
*
* **When to use**
*
* Use to create a custom tracing backend value that Effect can use when
* creating spans.
*
* **Details**
*
* `make` returns the supplied implementation object unchanged. The object must
* satisfy the `Tracer` contract, including a `span` method that returns a
* `Span`.
*
* @see {@link Span} for the span values returned by tracer implementations
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const make$25 = (options) => options;
/**
* Context reference for disabling trace propagation.
*
* **When to use**
*
* Use to prevent spans in a scope from propagating tracing context.
*
* **Details**
*
* When enabled on fiber or span annotations, new spans are created as
* non-propagating no-op spans and disabled spans are skipped when deriving a
* parent span.
*
* **Example** (Disabling span propagation)
*
* ```ts import.meta.vitest
* import { Effect, Tracer } from "effect"
*
* // Disable span propagation for a specific effect
* const program = Tracer.DisablePropagation.pipe(
*   Effect.provideService(Tracer.DisablePropagation, true)
* )
*
* await Effect.runPromise(program) // => true
* ```
*
* @stability stable
* @category services
* @since 3.12.0
*/
const DisablePropagation = /*#__PURE__*/ Reference("effect/Tracer/DisablePropagation", { defaultValue: constFalse });
/**
* Context reference for controlling the current trace level for dynamic filtering.
*
* **When to use**
*
* Use to set the default trace level for spans in a scope when span options do
* not provide `level`.
*
* **Details**
*
* The default value is `"Info"`. Span creation uses `options.level ??
* CurrentTraceLevel` before applying `MinimumTraceLevel`.
*
* @see {@link MinimumTraceLevel} for the threshold that decides whether spans at that level are sampled
*
* @stability stable
* @category services
* @since 4.0.0
*/
const CurrentTraceLevel = /*#__PURE__*/ Reference("effect/Tracer/CurrentTraceLevel", { defaultValue: () => "Info" });
/**
* Context reference for setting the minimum trace level threshold. Spans and their
* descendants below this level will have their sampling decision forced to
* false, preventing them from being exported.
*
* **When to use**
*
* Use to set the trace-level threshold that controls whether spans are sampled
* by default.
*
* **Details**
*
* The default value is `"All"`. Span creation compares the span level from
* `options.level ?? CurrentTraceLevel` against this threshold.
*
* **Gotchas**
*
* Explicit `options.sampled` bypasses threshold computation.
*
* @see {@link CurrentTraceLevel} for the default span level used when options do not specify one
*
* @stability stable
* @category services
* @since 4.0.0
*/
const MinimumTraceLevel = /*#__PURE__*/ Reference("effect/Tracer/MinimumTraceLevel", { defaultValue: () => "All" });
/**
* Defines the string key for the active tracer context reference.
*
* **When to use**
*
* Use when you need the raw context key for active tracer lookup in lower-level
* tracing code.
*
* @stability stable
* @category constants
* @since 4.0.0
*/
const TracerKey = "effect/Tracer";
/**
* Context reference for the active tracer service. By default it uses the
* native tracer, which creates `NativeSpan` instances.
*
* **Example** (Accessing the current tracer)
*
* ```ts import.meta.vitest
* import { Effect, Tracer } from "effect"
*
* // Access the current tracer from the context
* const program = Effect.gen(function*() {
*   const tracer = yield* Effect.service(Tracer.Tracer)
*   // Or use the built-in tracer effect
*   const tracerFromAccessor = yield* Effect.tracer
*   return tracer === tracerFromAccessor
* })
*
* await Effect.runPromise(program) // => true
* ```
*
* @stability stable
* @category services
* @since 2.0.0
*/
const Tracer = /*#__PURE__*/ Reference(TracerKey, {
	fiberCached: true,
	defaultValue: () => nativeTracer
});
/**
* The default `Tracer` implementation backing the `Tracer` reference. It
* creates in-memory `NativeSpan` instances and does not export them anywhere.
*
* **Details**
*
* Runtime code can compare the active tracer against `nativeTracer` to detect
* that no tracing backend is installed and skip work that only a backend could
* observe, such as recording span attributes.
*
* @stability stable
* @category references
* @since 4.0.0
*/
const nativeTracer = /*#__PURE__*/ make$25({ span: (options) => new NativeSpan(options) });
/**
* Default in-memory `Span` implementation used by the native tracer. It
* generates span and trace identifiers, stores attributes, events, and links,
* and records `Started` or `Ended` status.
*
* **Details**
*
* The constructor initializes the span with `Started` status. Trace and span
* identifiers, the attribute map, and the event list are created lazily on
* first access, so spans that are never inspected allocate as little as
* possible. Attributes, events, links, and status are mutated through `Span`
* methods.
*
* @see {@link Span} for the interface implemented by native spans
*
* @stability stable
* @category models
* @since 4.0.0
*/
var NativeSpan = class {
	_tag = "Span";
	sampled;
	name;
	parent;
	annotations;
	links;
	startTime;
	kind;
	status;
	_traceId = void 0;
	_spanId = void 0;
	_attributes = void 0;
	_events = void 0;
	constructor(options) {
		this.name = options.name;
		this.parent = options.parent;
		this.annotations = options.annotations;
		this.links = options.links;
		this.startTime = options.startTime;
		this.kind = options.kind;
		this.sampled = options.sampled;
		this.status = {
			_tag: "Started",
			startTime: options.startTime
		};
	}
	get traceId() {
		return this._traceId ??= getOrUndefined$1(this.parent)?.traceId ?? random(32);
	}
	get spanId() {
		return this._spanId ??= random(16);
	}
	get attributes() {
		return this._attributes ??= /* @__PURE__ */ new Map();
	}
	get events() {
		return this._events ??= [];
	}
	end(endTime, exit) {
		this.status = {
			_tag: "Ended",
			endTime,
			exit,
			startTime: this.status.startTime
		};
	}
	attribute(key, value) {
		this.attributes.set(key, value);
	}
	event(name, startTime, attributes) {
		this.events.push([
			name,
			startTime,
			attributes ?? {}
		]);
	}
	addLinks(links) {
		this.links.push(...links);
	}
};
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/metric.js
/** @internal */
const FiberRuntimeMetricsKey = "effect/Metric/FiberRuntimeMetrics";
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/references.js
/** @internal */
const CurrentStackFrame = /*#__PURE__*/ Reference("effect/References/CurrentStackFrame", {
	fiberCached: true,
	defaultValue: constUndefined
});
/** @internal */
const TracerEnabled = /*#__PURE__*/ Reference("effect/References/TracerEnabled", {
	fiberCached: true,
	defaultValue: constTrue
});
/** @internal */
const TracerTimingEnabled = /*#__PURE__*/ Reference("effect/References/TracerTimingEnabled", { defaultValue: constTrue });
/** @internal */
const TracerSpanAnnotations = /*#__PURE__*/ Reference("effect/References/TracerSpanAnnotations", { defaultValue: () => ({}) });
/** @internal */
const TracerSpanLinks = /*#__PURE__*/ Reference("effect/References/TracerSpanLinks", { defaultValue: () => [] });
/** @internal */
const CurrentLogAnnotations = /*#__PURE__*/ Reference("effect/References/CurrentLogAnnotations", { defaultValue: () => ({}) });
/** @internal */
const CurrentLogLevel = /*#__PURE__*/ Reference("effect/References/CurrentLogLevel", {
	fiberCached: true,
	defaultValue: () => "Info"
});
/** @internal */
const MinimumLogLevel = /*#__PURE__*/ Reference("effect/References/MinimumLogLevel", {
	fiberCached: true,
	defaultValue: () => "Info"
});
/** @internal */
const CurrentLogSpans = /*#__PURE__*/ Reference("effect/References/CurrentLogSpans", { defaultValue: () => [] });
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/tracer.js
/** @internal */
const addSpanStackTrace = (options) => {
	if (options?.captureStackTrace === false) return options;
	else if (options?.captureStackTrace !== void 0 && typeof options.captureStackTrace !== "boolean") return options;
	const limit = getStackTraceLimit();
	if (limit === 0 && options?.captureStackTrace !== true) return {
		...options,
		captureStackTrace: false
	};
	setStackTraceLimit(3);
	const traceError = /* @__PURE__ */ new Error();
	setStackTraceLimit(limit);
	return {
		...options,
		captureStackTrace: spanCleaner(() => traceError.stack)
	};
};
/** @internal */
const makeStackCleaner = (line) => (stack) => {
	let cache;
	return () => {
		if (cache !== void 0) return cache;
		const trace = stack();
		if (!trace) return void 0;
		const lines = trace.split("\n");
		if (lines[line] !== void 0) {
			cache = lines[line].trim();
			return cache;
		}
	};
};
const spanCleaner = /*#__PURE__*/ makeStackCleaner(3);
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/effect.js
/** @internal */
var Interrupt = class extends ReasonBase {
	constructor(fiberId, annotations = constEmptyAnnotations) {
		super("Interrupt", annotations, "Interrupted");
		this.fiberId = fiberId;
	}
	toString() {
		return `Interrupt(${this.fiberId})`;
	}
	toJSON() {
		return {
			_tag: "Interrupt",
			fiberId: this.fiberId
		};
	}
	[symbol](that) {
		return isInterruptReason(that) && this.fiberId === that.fiberId && this.annotations === that.annotations;
	}
	[symbol$1]() {
		return combine(string$1(`${this._tag}:${this.fiberId}`))(random$1(this.annotations));
	}
};
/** @internal */
const causeInterrupt = (fiberId) => new CauseImpl([new Interrupt(fiberId)]);
/** @internal */
const findFail = (self) => {
	const reason = self.reasons.find(isFailReason$1);
	return reason ? succeed$6(reason) : fail$6(self);
};
/** @internal */
const findError = (self) => {
	for (let i = 0; i < self.reasons.length; i++) {
		const reason = self.reasons[i];
		if (reason._tag === "Fail") return succeed$6(reason.error);
	}
	return fail$6(self);
};
/** @internal */
const findErrorOption$1 = /*#__PURE__*/ toOption$1(findError);
/** @internal */
const hasInterrupts = (self) => self.reasons.some(isInterruptReason);
/** @internal */
const causeFilterInterruptors = (self) => {
	let interruptors;
	for (let i = 0; i < self.reasons.length; i++) {
		const f = self.reasons[i];
		if (f._tag !== "Interrupt") continue;
		interruptors ??= /* @__PURE__ */ new Set();
		if (f.fiberId !== void 0) interruptors.add(f.fiberId);
	}
	return interruptors ? succeed$6(interruptors) : fail$6(self);
};
/** @internal */
const hasInterruptsOnly$1 = (self) => self.reasons.length > 0 && self.reasons.every(isInterruptReason);
/** @internal */
const reasonAnnotations$1 = (self) => makeUnsafe$9(self.annotations);
/** @internal */
const causeMap = /*#__PURE__*/ dual(2, (self, f) => {
	let hasFail = false;
	const failures = self.reasons.map((failure) => {
		if (isFailReason$1(failure)) {
			hasFail = true;
			return new Fail(f(failure.error), failure.annotations);
		}
		return failure;
	});
	return hasFail ? causeFromReasons(failures) : self;
});
/** @internal */
const causeSquash = (self) => {
	let die;
	for (const reason of self.reasons) {
		if (reason._tag === "Fail") return reason.error;
		if (reason._tag === "Die") die ??= reason;
	}
	if (die !== void 0) return die.defect;
	if (self.reasons.length > 0) return new globalThis.Error("All fibers interrupted without error");
	return new globalThis.Error("Empty cause");
};
/** @internal */
const causePrettyErrors = (self, options) => {
	const errors = [];
	const interrupts = [];
	if (self.reasons.length === 0) return errors;
	const prevStackLimit = getStackTraceLimit();
	if (prevStackLimit !== 0) setStackTraceLimit(1);
	try {
		for (const failure of self.reasons) {
			if (failure._tag === "Interrupt") {
				interrupts.push(failure);
				continue;
			}
			errors.push(causePrettyError(failure._tag === "Die" ? failure.defect : failure.error, failure.annotations, options));
		}
		if (errors.length === 0) {
			const cause = /* @__PURE__ */ new Error("The fiber was interrupted by:");
			cause.name = "InterruptCause";
			cause.stack = interruptCauseStack(cause, interrupts);
			const error = new globalThis.Error("All fibers interrupted without error", { cause });
			error.name = "InterruptError";
			error.stack = `${error.name}: ${error.message}`;
			errors.push(causePrettyError(error, interrupts[0].annotations, options));
		}
	} finally {
		if (prevStackLimit !== 0) setStackTraceLimit(prevStackLimit);
	}
	return errors;
};
/** @internal */
const causePrettyError = (original, annotations, options) => {
	const kind = typeof original;
	let error;
	if (original && kind === "object") {
		error = new globalThis.Error(causePrettyMessage(original), { cause: original.cause ? causePrettyError(original.cause) : void 0 });
		if (typeof original.name === "string") error.name = original.name;
		if (typeof original.stack === "string") error.stack = cleanErrorStack(original.stack, error, annotations);
		else {
			const stack = `${error.name}: ${error.message}`;
			error.stack = annotations ? addStackAnnotations(stack, annotations) : stack;
		}
		if (options?.includeCauseInStack) error.stack = renderPrettyError(error);
		for (const key of Object.keys(original)) if (!(key in error)) error[key] = original[key];
	} else {
		error = new globalThis.Error(!original ? `Unknown error: ${original}` : kind === "string" ? original : formatJson(original));
		const stack = `${error.name}: ${error.message}`;
		error.stack = annotations ? addStackAnnotations(stack, annotations) : stack;
	}
	return error;
};
const causePrettyMessage = (u) => {
	if (typeof u.message === "string") return u.message;
	else if (typeof u.toString === "function" && u.toString !== Object.prototype.toString && u.toString !== Array.prototype.toString) try {
		return u.toString();
	} catch {}
	return formatJson(u);
};
const locationRegExp = /\((.*)\)/g;
const cleanErrorStack = (stack, error, annotations) => {
	const message = `${error.name}: ${error.message}`;
	const lines = (stack.startsWith(message) ? stack.slice(message.length) : stack).split("\n");
	const out = [message];
	for (let i = 1; i < lines.length; i++) {
		if (/Generator\.next|~effect\/(?:Effect|Utils)/.test(lines[i])) break;
		out.push(lines[i]);
	}
	return annotations ? addStackAnnotations(out.join("\n"), annotations) : out.join("\n");
};
const addStackAnnotations = (stack, annotations) => {
	const frame = annotations?.get(StackTraceKey.key);
	if (frame) stack = `${stack}\n${currentStackTrace(frame)}`;
	return stack;
};
const interruptCauseStack = (error, interrupts) => {
	const out = [`${error.name}: ${error.message}`];
	for (const current of interrupts) {
		const fiberId = current.fiberId !== void 0 ? `#${current.fiberId}` : "unknown";
		const frame = current.annotations.get(InterruptorStackTrace.key);
		out.push(`    at fiber (${fiberId})`);
		if (frame) out.push(currentStackTrace(frame));
	}
	return out.join("\n");
};
const currentStackTrace = (frame) => {
	const out = [];
	let current = frame;
	let i = 0;
	while (current && i < 10) {
		const stack = current.stack();
		if (stack) {
			const locationMatchAll = stack.matchAll(locationRegExp);
			let match = false;
			for (const [, location] of locationMatchAll) {
				match = true;
				out.push(`    at ${current.name} (${location})`);
			}
			if (!match) out.push(`    at ${current.name} (${stack.replace(/^at /, "")})`);
		} else out.push(`    at ${current.name}`);
		current = current.parent;
		i++;
	}
	return out.join("\n");
};
/** @internal */
const causePretty = (cause) => causePrettyErrors(cause).map(renderPrettyError).join("\n");
const renderPrettyError = (e) => e.cause ? `${e.stack} {\n${renderErrorCause(e.cause, "  ")}\n}` : e.stack;
const renderErrorCause = (cause, prefix) => {
	const lines = cause.stack.split("\n");
	let stack = `${prefix}[cause]: ${lines[0]}`;
	for (let i = 1, len = lines.length; i < len; i++) stack += `\n${prefix}${lines[i]}`;
	if (cause.cause) stack += ` {\n${renderErrorCause(cause.cause, `${prefix}  `)}\n${prefix}}`;
	return stack;
};
/** @internal */
const FiberTypeId = "~effect/Fiber";
const fiberVariance = {
	_A: identity,
	_E: identity
};
const fiberIdStore = { id: 0 };
const AsyncResource = /*#__PURE__*/ (() => {
	try {
		return globalThis.process?.getBuiltinModule?.("node:async_hooks")?.AsyncResource;
	} catch {
		return;
	}
})();
const captureAsyncContext = () => AsyncResource === void 0 ? void 0 : new AsyncResource("effect/Fiber");
/** @internal */
const getCurrentFiber = () => globalThis[currentFiberTypeId];
/** @internal */
var FiberImpl = class {
	constructor(context, interruptible = true) {
		this.setContext(context);
		this.id = ++fiberIdStore.id;
		this.currentOpCount = 0;
		this.interruptible = interruptible;
		this._stack = [];
		this._observers = void 0;
		this._exit = void 0;
		this._children = void 0;
		this._interruptedCause = void 0;
		this._yielded = void 0;
		this._running = false;
		this._deferredInterrupt = false;
		this._parent = void 0;
		this._asyncContext = void 0;
		this.cache.runtimeMetrics?.recordFiberStart(this.context);
	}
	get [FiberTypeId]() {
		return fiberVariance;
	}
	get currentDispatcher() {
		return this._dispatcher ??= this.cache.scheduler.makeDispatcher();
	}
	getRef(ref) {
		return get$4(this.context, ref);
	}
	addObserver(cb) {
		if (this._exit) {
			cb(this._exit);
			return constVoid;
		}
		if (this._observers === void 0) this._observers = [cb];
		else this._observers.push(cb);
		return () => this.removeObserver(cb);
	}
	removeObserver(cb) {
		if (this._exit || this._observers === void 0) return;
		const index = this._observers.indexOf(cb);
		if (index >= 0) this._observers.splice(index, 1);
	}
	interruptUnsafe(fiberId, annotations) {
		if (this._exit) return;
		let cause = causeInterrupt(fiberId);
		if (this.cache.stackFrame) cause = causeAnnotate(cause, make$27(StackTraceKey, this.cache.stackFrame));
		if (annotations) cause = causeAnnotate(cause, annotations);
		this._interruptedCause = this._interruptedCause ? causeCombine(this._interruptedCause, cause) : cause;
		if (this.interruptible) {
			if (this._running) this._deferredInterrupt = true;
			else this.evaluate(failCause$3(this._interruptedCause));
		}
	}
	pollUnsafe() {
		return this._exit;
	}
	evaluate(effect) {
		if (this._exit) return;
		else if (this._asyncContext !== void 0) {
			const asyncContext = this._asyncContext;
			this._asyncContext = void 0;
			return asyncContext.runInAsyncScope(this.evaluate, this, effect);
		} else if (this._yielded !== void 0) {
			const yielded = this._yielded;
			this._yielded = void 0;
			yielded();
		}
		const exit = this.runLoop(effect);
		if (exit === Yield) {
			this._asyncContext = captureAsyncContext();
			return;
		}
		const interruptChildren = fiberMiddleware.interruptChildren && fiberMiddleware.interruptChildren(this);
		if (interruptChildren !== void 0) return this.evaluate(flatMap$2(interruptChildren, () => exit));
		this._exit = exit;
		this.cache.runtimeMetrics?.recordFiberEnd(this.context, this._exit);
		if (this._parent) {
			this._parent._children?.delete(this);
			this._parent = void 0;
		}
		if (this._observers !== void 0) {
			const observers = this._observers;
			this._observers = void 0;
			for (let i = 0; i < observers.length; i++) observers[i](exit);
		}
		this._stack.length = 0;
		this._children = void 0;
		this.context = empty$8();
	}
	runLoop(effect) {
		const prevFiber = globalThis[currentFiberTypeId];
		globalThis[currentFiberTypeId] = this;
		const prevRunning = this._running;
		this._running = true;
		let yielding = false;
		let current = effect;
		this.currentOpCount = 0;
		try {
			while (true) try {
				if (this._deferredInterrupt) {
					this._deferredInterrupt = false;
					current = failCause$3(this._interruptedCause);
				}
				this.currentOpCount++;
				const cache = this.cache;
				if (!yielding && !cache.preventYield && cache.scheduler.shouldYield(this)) {
					yielding = true;
					const prev = current;
					current = flatMap$2(yieldNow, () => prev);
				}
				current = cache.tracerContext ? cache.tracerContext(current, this) : current[evaluate](this);
				if (current === Yield) {
					const yielded = this._yielded;
					if (ExitTypeId in yielded) {
						this._deferredInterrupt = false;
						this._yielded = void 0;
						return yielded;
					} else if (this._deferredInterrupt) {
						this._yielded = void 0;
						yielded();
						continue;
					}
					return Yield;
				}
			} catch (error) {
				if (!hasProperty(current, evaluate)) return exitDie(`Fiber.runLoop: Not a valid effect: ${String(current)}`);
				current = exitDie(error);
			}
		} finally {
			this._running = prevRunning;
			globalThis[currentFiberTypeId] = prevFiber;
		}
	}
	getCont(symbol) {
		if (this._deferredInterrupt) {
			this._deferredInterrupt = false;
			return deferredInterruptCont;
		}
		while (true) {
			const op = this._stack.pop();
			if (!op) return void 0;
			const all = op[contAll];
			if (all !== void 0) {
				const cont = all.call(op, this);
				if (cont) {
					cont[symbol] = cont;
					return cont;
				}
			}
			if (op[symbol]) return op;
		}
	}
	succeedWith(value) {
		if ((++this.currentOpCount & maxInlineSteps - 1) === 0) return exitSucceed(value);
		const cont = this.getCont(contA);
		return cont ? cont[contA](value, this) : this.yieldWith(exitSucceed(value));
	}
	yieldWith(value) {
		this._yielded = value;
		return Yield;
	}
	children() {
		return this._children ??= /* @__PURE__ */ new Set();
	}
	pipe() {
		return pipeArguments(this, arguments);
	}
	setContext(context) {
		const previous = this.context;
		this.context = context;
		if (previous !== void 0 && hasSameCache(previous, context)) return;
		const root = context.cacheRoot;
		const cache = root._fiberCache ??= makeFiberContextCache(context);
		if (this.cache?.scheduler !== cache.scheduler) this._dispatcher = void 0;
		this.cache = cache;
	}
	get currentSpanLocal() {
		const span = this.cache.span;
		return span?._tag === "Span" ? span : void 0;
	}
};
const makeFiberContextCache = (context) => {
	const currentTracer = getOrUndefinedUnsafe(context, TracerKey);
	return {
		scheduler: get$4(context, Scheduler),
		tracer: currentTracer,
		tracerContext: currentTracer ? currentTracer["context"] : void 0,
		tracerEnabled: get$4(context, TracerEnabled),
		span: getOrUndefinedUnsafe(context, ParentSpanKey),
		logLevel: get$4(context, CurrentLogLevel),
		minimumLogLevel: get$4(context, MinimumLogLevel),
		stackFrame: get$4(context, CurrentStackFrame),
		runtimeMetrics: getOrUndefinedUnsafe(context, FiberRuntimeMetricsKey),
		maxOpsBeforeYield: get$4(context, MaxOpsBeforeYield),
		preventYield: get$4(context, PreventSchedulerYield)
	};
};
const deferredInterruptCont = {
	[contA](_value, fiber) {
		return failCause$3(fiber._interruptedCause);
	},
	[contE](_cause, fiber) {
		return failCause$3(fiber._interruptedCause);
	}
};
const maxInlineSteps = 32;
const fiberMiddleware = { interruptChildren: void 0 };
const fiberStackAnnotations = (fiber) => {
	if (!fiber.cache.stackFrame) return void 0;
	const annotations = /* @__PURE__ */ new Map();
	annotations.set(InterruptorStackTrace.key, fiber.cache.stackFrame);
	return makeUnsafe$9(annotations);
};
/** @internal */
const fiberAwait = (self) => {
	const impl = self;
	if (impl._exit) return succeed$5(impl._exit);
	return callback$2((resume) => {
		if (impl._exit) return resume(succeed$5(impl._exit));
		return sync$1(self.addObserver((exit) => resume(succeed$5(exit))));
	});
};
/** @internal */
const fiberAwaitAll = (self) => callback$2((resume) => {
	const iter = self[Symbol.iterator]();
	const exits = [];
	let cancel = void 0;
	function loop() {
		let result = iter.next();
		while (!result.done) {
			if (result.value._exit) {
				exits.push(result.value._exit);
				result = iter.next();
				continue;
			}
			cancel = result.value.addObserver((exit) => {
				exits.push(exit);
				loop();
			});
			return;
		}
		resume(succeed$5(exits));
	}
	loop();
	return sync$1(() => cancel?.());
});
/** @internal */
const fiberInterrupt = (self) => withFiber$1((fiber) => fiberInterruptAs(self, fiber.id));
/** @internal */
const fiberInterruptAs = /*#__PURE__*/ dual((args) => hasProperty(args[0], FiberTypeId), (self, fiberId, annotations) => withFiber$1((parent) => {
	let ann = fiberStackAnnotations(parent);
	ann = ann && annotations ? merge$3(ann, annotations) : ann ?? annotations;
	self.interruptUnsafe(fiberId, ann);
	return asVoid$1(fiberAwait(self));
}));
/** @internal */
const fiberInterruptAll = (fibers) => withFiber$1((parent) => {
	const annotations = fiberStackAnnotations(parent);
	let fiberArr = empty$6();
	for (const fiber of fibers) {
		fiber.interruptUnsafe(parent.id, annotations);
		fiberArr.push(fiber);
	}
	return asVoid$1(fiberAwaitAll(fiberArr));
});
/** @internal */
const fiberInterruptAllAs = /*#__PURE__*/ dual(2, (fibers, fiberId) => withFiber$1((parent) => {
	const annotations = fiberStackAnnotations(parent);
	const fiberArr = empty$6();
	for (const fiber of fibers) {
		fiber.interruptUnsafe(fiberId, annotations);
		fiberArr.push(fiber);
	}
	return asVoid$1(fiberAwaitAll(fiberArr));
}));
/** @internal */
const succeed$5 = exitSucceed;
/** @internal */
const failCause$3 = exitFailCause;
/** @internal */
const fail$5 = exitFail;
/** @internal */
const sync$1 = /*#__PURE__*/ makePrimitive({
	op: "Sync",
	[evaluate](fiber) {
		const value = this[args]();
		const cont = fiber.getCont(contA);
		return cont ? cont[contA](value, fiber) : fiber.yieldWith(exitSucceed(value));
	}
});
/** @internal */
const suspend$3 = /*#__PURE__*/ makePrimitive({
	op: "Suspend",
	[evaluate](_fiber) {
		return this[args]();
	}
});
/** @internal */
const fromResult$1 = /*#__PURE__*/ match$2({
	onFailure: fail$5,
	onSuccess: succeed$5
});
/** @internal */
const yieldNow = /*#__PURE__*/ (/* @__PURE__ */ makePrimitive({
	op: "Yield",
	[evaluate](fiber) {
		let resumed = false;
		fiber.currentDispatcher.scheduleTask(() => {
			if (resumed) return;
			fiber.evaluate(exitVoid);
		}, this[args] ?? 0);
		return fiber.yieldWith(() => {
			resumed = true;
		});
	}
}))(0);
/** @internal */
const failCauseSync$1 = (evaluate) => suspend$3(() => failCause$3(evaluate()));
/** @internal */
const die$2 = (defect) => exitDie(defect);
/** @internal */
const failSync = (error) => suspend$3(() => fail$5(error()));
/** @internal */
const void_$2 = /*#__PURE__*/ succeed$5(void 0);
/** @internal */
const try_$1 = (options) => {
	const evaluate = typeof options === "function" ? options : options.try;
	const catcher = typeof options === "function" ? (cause) => new UnknownError$1(cause, "An error occurred in Effect.try") : options.catch;
	return suspend$3(() => {
		try {
			return succeed$5(evaluate());
		} catch (err) {
			return fail$5(catcher(err));
		}
	});
};
/** @internal */
const tryPromise$1 = (options) => {
	const f = typeof options === "function" ? options : options.try;
	const catcher = typeof options === "function" ? (cause) => new UnknownError$1(cause, "An error occurred in Effect.tryPromise") : options.catch;
	return callbackOptions(function(resume, signal) {
		const failWithCatch = (cause) => suspend$3(() => {
			try {
				return fail$5(internalCall(() => catcher(cause)));
			} catch (err) {
				return die$2(err);
			}
		});
		try {
			f(signal).then((a) => resume(succeed$5(a)), (e) => resume(failWithCatch(e)));
		} catch (err) {
			resume(failWithCatch(err));
		}
	}, f.length !== 0);
};
/** @internal */
const withFiberId = (f) => withFiber$1((fiber) => f(fiber.id));
const callbackOptions = /*#__PURE__*/ function() {
	const Proto = /*#__PURE__*/ makePrimitiveProto({
		op: "Async",
		[evaluate](fiber) {
			let resumed = false;
			let yielded = false;
			const controller = this.withSignal ? new AbortController() : void 0;
			const onCancel = this.register.call(fiber.cache.scheduler, (effect) => {
				if (resumed) return;
				resumed = true;
				if (yielded) fiber.evaluate(effect);
				else yielded = effect;
			}, controller?.signal);
			if (yielded !== false) return yielded;
			yielded = true;
			fiber._yielded = () => {
				resumed = true;
			};
			if (controller === void 0 && onCancel === void 0) return Yield;
			fiber._stack.push(asyncFinalizer(() => {
				resumed = true;
				controller?.abort();
				return onCancel ?? exitVoid;
			}));
			return Yield;
		}
	});
	const AsyncImpl = function(register, withSignal) {
		this.register = register;
		this.withSignal = withSignal;
	};
	AsyncImpl.prototype = Proto;
	return function(register, withSignal) {
		return new AsyncImpl(register, withSignal);
	};
}();
const asyncFinalizer = /*#__PURE__*/ makePrimitive({
	op: "AsyncFinalizer",
	[contAll](fiber) {
		if (fiber.interruptible) {
			fiber.interruptible = false;
			fiber._stack.push(setInterruptibleTrue);
		}
	},
	[contE](cause, _fiber) {
		return hasInterrupts(cause) ? flatMap$2(combineFinalizerCause(exitFailCause(cause), this[args]()), () => failCause$3(cause)) : failCause$3(cause);
	}
});
/** @internal */
const callback$2 = (register) => callbackOptions(register, register.length >= 2);
/** @internal */
const never = /*#__PURE__*/ callback$2(constVoid);
/** @internal */
const gen$1 = (...args) => {
	if (args.length === 1) {
		const body = args[0];
		return suspend$3(() => fromIteratorUnsafe(body()));
	}
	const [options, body] = args;
	return suspend$3(() => fromIteratorUnsafe(body.call(options.self)));
};
/** @internal */
const fnUntraced$1 = (body, ...pipeables) => {
	const fn = pipeables.length === 0 ? function() {
		return suspend$3(() => fromIteratorUnsafe(body.apply(this, arguments)));
	} : function() {
		let effect = suspend$3(() => fromIteratorUnsafe(body.apply(this, arguments)));
		for (let i = 0; i < pipeables.length; i++) effect = pipeables[i](effect, ...arguments);
		return effect;
	};
	return defineFunctionLength(body.length, fn);
};
const defineFunctionLength = (length, fn) => Object.defineProperty(fn, "length", {
	value: length,
	configurable: true
});
const fnStackCleaner = /*#__PURE__*/ makeStackCleaner(2);
/** @internal */
const fn$1 = function() {
	const nameFirst = typeof arguments[0] === "string";
	const name = nameFirst ? arguments[0] : "Effect.fn";
	const spanOptions = nameFirst ? arguments[1] : void 0;
	const prevLimit = getStackTraceLimit();
	let defError;
	if (prevLimit !== 0) {
		setStackTraceLimit(2);
		defError = new globalThis.Error();
		setStackTraceLimit(prevLimit);
	}
	if (nameFirst) return (body, ...pipeables) => makeFn(name, body, defError, pipeables, nameFirst, spanOptions);
	return makeFn(name, arguments[0], defError, Array.prototype.slice.call(arguments, 1), nameFirst, spanOptions);
};
const makeFn = (name, bodyOrOptions, defError, pipeables, addSpan, spanOptions) => {
	const body = typeof bodyOrOptions === "function" ? bodyOrOptions : pipeables.shift().bind(bodyOrOptions.self);
	const definitionName = `${name} (definition)`;
	const definitionStack = defError ? fnStackCleaner(() => defError.stack) : constUndefined;
	return defineFunctionLength(body.length, function(...args) {
		let result = suspend$3(() => {
			const iter = body.apply(this, arguments);
			return isEffect$1(iter) ? iter : fromIteratorUnsafe(iter);
		});
		for (let i = 0; i < pipeables.length; i++) result = pipeables[i](result, ...args);
		if (!isEffect$1(result)) return result;
		const prevLimit = getStackTraceLimit();
		let callError;
		if (prevLimit !== 0) {
			setStackTraceLimit(2);
			callError = new globalThis.Error();
			setStackTraceLimit(prevLimit);
		}
		return updateService(addSpan ? useSpan(name, spanOptions, (span) => provideParentSpan(result, span)) : result, CurrentStackFrame, (prev) => ({
			name,
			stack: callError ? fnStackCleaner(() => callError.stack) : constUndefined,
			parent: {
				name: definitionName,
				stack: definitionStack,
				parent: prev
			}
		}));
	});
};
/** @internal */
const fnUntracedEager$1 = (body, ...pipeables) => defineFunctionLength(body.length, pipeables.length === 0 ? function() {
	return fromIteratorEagerUnsafe(() => body.apply(this, arguments));
} : function() {
	let effect = fromIteratorEagerUnsafe(() => body.apply(this, arguments));
	for (const pipeable of pipeables) effect = pipeable(effect, ...arguments);
	return effect;
});
const fromIteratorEagerUnsafe = (evaluate) => {
	try {
		const iterator = evaluate();
		let value = void 0;
		while (true) {
			const state = iterator.next(value);
			if (state.done) return succeed$5(state.value);
			const primitive = state.value;
			if (primitive && primitive._tag === "Success") {
				value = primitive.value;
				continue;
			} else if (primitive && primitive._tag === "Failure") return state.value;
			else {
				let isFirstExecution = true;
				return suspend$3(() => {
					if (isFirstExecution) {
						isFirstExecution = false;
						return flatMap$2(state.value, (value) => fromIteratorUnsafe(iterator, value));
					} else return suspend$3(() => fromIteratorUnsafe(evaluate()));
				});
			}
		}
	} catch (error) {
		return die$2(error);
	}
};
const fromIteratorUnsafe = /*#__PURE__*/ function() {
	const Proto = /*#__PURE__*/ makePrimitiveProto({
		op: "Iterator",
		[contA](value, fiber) {
			const iter = this.iterator;
			while (true) {
				const state = iter.next(value);
				if (state.done) return succeed$5(state.value);
				if (!effectIsExit(state.value)) {
					fiber._stack.push(this);
					return state.value;
				} else if (state.value._tag === "Failure") return state.value;
				value = state.value.value;
			}
		},
		[evaluate](fiber) {
			return this[contA](this.initial, fiber);
		}
	});
	const IteratorImpl = function(iterator, initial) {
		this.iterator = iterator;
		this.initial = initial;
	};
	IteratorImpl.prototype = Proto;
	return function(iterator, initial) {
		return new IteratorImpl(iterator, initial);
	};
}();
/** @internal */
const as$1 = /*#__PURE__*/ dual(2, (self, value) => new ContImpl(self, returnPayload, succeed$5(value)));
const evaluateCont = function(fiber) {
	fiber._stack.push(this);
	return this[args];
};
const OnSuccessProto = /*#__PURE__*/ makePrimitiveProto({
	op: "OnSuccess",
	[evaluate]: evaluateCont
});
const ContImpl = function(self, cont, payload) {
	this[args] = self;
	this[contA] = cont;
	this.payload = payload;
};
ContImpl.prototype = OnSuccessProto;
const returnPayload = function() {
	return this.payload;
};
const succeedPayload = function(_value, fiber) {
	return fiber.succeedWith(this.payload);
};
const continuationMarksStack = /*#__PURE__*/ (() => {
	if (getStackTraceLimit() === 0) return false;
	const marker = "~effect/Effect/stackProbe";
	return { [marker]: function stackProbe() {
		return (/* @__PURE__ */ new Error()).stack;
	} }[marker]()?.includes("[as " + marker + "]") === true;
})();
const mapCont = function(value, fiber) {
	const f = this.payload;
	return fiber.succeedWith(continuationMarksStack ? f(value) : internalCall(() => f(value)));
};
const andThenCont = function(value) {
	const f = this.payload;
	return f(value);
};
const tapCont = function(value) {
	const f = this.payload;
	return new ContImpl(f(value), succeedPayload, value);
};
const tapEffectCont = function(value) {
	return new ContImpl(this.payload, succeedPayload, value);
};
/** @internal */
const asSome$1 = (self) => map$5(self, some);
/** @internal */
const andThen$1 = /*#__PURE__*/ dual(2, (self, f) => new ContImpl(self, isEffect$1(f) ? returnPayload : andThenCont, f));
/** @internal */
const tap$1 = /*#__PURE__*/ dual(2, (self, f) => new ContImpl(self, isEffect$1(f) ? tapEffectCont : tapCont, f));
/** @internal */
const asVoid$1 = (self) => new ContImpl(self, returnPayload, exitVoid);
/** @internal */
const raceAllFirst = (all, options) => withFiber$1((parent) => {
	const fibers = /* @__PURE__ */ new Set();
	onExitUnsafe(parent, () => fibers.size === 0 ? void 0 : fiberInterruptAll(fibers));
	return callback$2((resume) => {
		let done = false;
		let i = 0;
		for (const effect of all) {
			if (done) break;
			const index = i++;
			const fiber = forkUnsafe$1(parent, effect, true, true, false);
			fibers.add(fiber);
			fiber.addObserver((exit) => {
				fibers.delete(fiber);
				const isWinner = !done;
				done = true;
				resume(exit);
				if (isWinner && options?.onWinner) options.onWinner({
					fiber,
					index,
					parentFiber: parent
				});
			});
		}
	});
});
/** @internal */
const raceFirst$1 = /*#__PURE__*/ dual((args) => isEffect$1(args[1]), (self, that, options) => raceAllFirst([self, that], options));
/** @internal */
const flatMap$2 = /*#__PURE__*/ dual(2, (self, f) => new ContImpl(self, andThenCont, f));
/** @internal */
const effectIsExit = (effect) => effect[ExitTypeId] !== void 0;
/** @internal */
const flatMapEager$1 = /*#__PURE__*/ dual(2, (self, f) => {
	if (effectIsExit(self)) return self._tag === "Success" ? f(self.value) : self;
	return flatMap$2(self, f);
});
/** @internal */
const flatten$1 = (self) => flatMap$2(self, identity);
/** @internal */
const map$5 = /*#__PURE__*/ dual(2, (self, f) => new ContImpl(self, mapCont, f));
/** @internal */
const mapEager$1 = /*#__PURE__*/ dual(2, (self, f) => effectIsExit(self) ? exitMap(self, f) : map$5(self, f));
/** @internal */
const catchEager$1 = /*#__PURE__*/ dual(2, (self, f) => {
	if (effectIsExit(self)) {
		if (self._tag === "Success") return self;
		const error = findError(self.cause);
		if (isFailure$1(error)) return self;
		return f(error.success);
	}
	return catch_$1(self, f);
});
/** @internal */
const exitInterrupt$1 = (fiberId) => exitFailCause(causeInterrupt(fiberId));
/** @internal */
const exitIsSuccess = (self) => self._tag === "Success";
/** @internal */
const exitIsFailure = (self) => self._tag === "Failure";
/** @internal */
const exitFilterCause = (self) => self._tag === "Failure" ? succeed$6(self.cause) : fail$6(self);
/** @internal */
const exitVoid = /*#__PURE__*/ exitSucceed(void 0);
/** @internal */
const exitMap = /*#__PURE__*/ dual(2, (self, f) => self._tag === "Success" ? exitSucceed(f(self.value)) : self);
/** @internal */
const exitZipRight = /*#__PURE__*/ dual(2, (self, that) => exitIsSuccess(self) ? that : self);
/** @internal */
const exitAsVoidAll = (exits) => {
	const failures = [];
	for (const exit of exits) if (exit._tag === "Failure") failures.push(...exit.cause.reasons);
	return failures.length === 0 ? exitVoid : exitFailCause(causeFromReasons(failures));
};
/** @internal */
const serviceOption$1 = (service) => withFiber$1((fiber) => succeed$5(getOption(fiber.context, service)));
/** @internal */
const updateContext = /*#__PURE__*/ dual(2, (self, f) => withFiber$1((fiber) => {
	const prevContext = fiber.context;
	const nextContext = f(prevContext);
	if (prevContext === nextContext) return self;
	fiber.setContext(nextContext);
	onExitUnsafe(fiber, () => {
		fiber.setContext(prevContext);
	});
	return self;
}));
/** @internal */
const updateService = /*#__PURE__*/ dual(3, (self, service, f) => updateContext(self, (s) => {
	const prev = getUnsafe$1(s, service);
	const next = f(prev);
	if (prev === next) return s;
	return add(s, service, next);
}));
/** @internal */
const contextWith = (f) => withFiber$1((fiber) => f(fiber.context));
/** @internal */
const provideContext$1 = /*#__PURE__*/ dual(2, (self, context) => {
	if (effectIsExit(self)) return self;
	return updateContext(self, merge$3(context));
});
/** @internal */
const provideService$1 = function() {
	if (arguments.length === 1) return dual(2, (self, impl) => provideServiceImpl(self, arguments[0], impl));
	return dual(3, (self, service, impl) => provideServiceImpl(self, service, impl)).apply(this, arguments);
};
const provideServiceImpl = (self, service, implementation) => updateContext(self, add(service, implementation));
/** @internal */
const forever$1 = /*#__PURE__*/ dual((args) => isEffect$1(args[0]), (self, options) => whileLoop$1({
	while: constTrue,
	body: constant(options?.disableYield ? self : flatMap$2(self, (_) => yieldNow)),
	step: constVoid
}));
/** @internal */
const catchCause$1 = /*#__PURE__*/ dual(2, (self, f) => new OnFailureImpl(self, f.length !== 1 ? (cause) => f(cause) : f));
const OnFailureProto = /*#__PURE__*/ makePrimitiveProto({
	op: "OnFailure",
	[evaluate]: evaluateCont
});
const OnFailureImpl = function(self, f) {
	this[args] = self;
	this[contE] = f;
};
OnFailureImpl.prototype = OnFailureProto;
/** @internal */
const catchCauseFilter = /*#__PURE__*/ dual(3, (self, filter, f) => catchCause$1(self, (cause) => {
	const eb = filter(cause);
	return isFailure$1(eb) ? failCause$3(eb.failure) : f(eb.success, cause);
}));
/** @internal */
const catch_$1 = /*#__PURE__*/ dual(2, (self, f) => catchCauseFilter(self, findError, (e) => f(e)));
/** @internal */
const catchIf = /*#__PURE__*/ dual((args) => isEffect$1(args[0]), (self, predicate, f, orElse) => catchCause$1(self, (cause) => {
	const error = findError(cause);
	if (isFailure$1(error)) return failCause$3(error.failure);
	if (!predicate(error.success)) return orElse ? orElse(error.success) : failCause$3(cause);
	return f(error.success);
}));
/** @internal */
const catchTag$1 = /*#__PURE__*/ dual((args) => isEffect$1(args[0]), (self, k, f, orElse) => {
	const pred = Array.isArray(k) ? (e) => hasProperty(e, "_tag") && k.includes(e._tag) : isTagged(k);
	return catchIf(self, pred, f, orElse);
});
/** @internal */
const mapError$1 = /*#__PURE__*/ dual(2, (self, f) => catch_$1(self, (error) => failSync(() => f(error))));
/** @internal */
const orDie$2 = (self) => catch_$1(self, die$2);
/** @internal */
const orElseSucceed$1 = /*#__PURE__*/ dual(2, (self, f) => catch_$1(self, (error) => sync$1(() => f(error))));
/** @internal */
const ignore$1 = /*#__PURE__*/ dual((args) => isEffect$1(args[0]), (self, options) => {
	if (!options?.log) return matchEffect$2(self, {
		onFailure: (_) => void_$2,
		onSuccess: (_) => void_$2
	});
	const logEffect = logWithLevel(options.log === true ? void 0 : options.log);
	return matchCauseEffect$1(self, {
		onFailure(cause) {
			const failure = findFail(cause);
			return isFailure$1(failure) ? failCause$3(failure.failure) : options.message === void 0 ? logEffect(cause) : logEffect(options.message, cause);
		},
		onSuccess: (_) => void_$2
	});
});
/** @internal */
const option$2 = (self) => match(self, {
	onFailure: none,
	onSuccess: some
});
/** @internal */
const result$1 = (self) => matchEager(self, {
	onFailure: fail$6,
	onSuccess: succeed$6
});
/** @internal */
const matchCauseEffect$1 = /*#__PURE__*/ dual(2, (self, options) => new OnSuccessAndFailureImpl(self, options.onSuccess.length !== 1 ? (a) => options.onSuccess(a) : options.onSuccess, options.onFailure.length !== 1 ? (cause) => options.onFailure(cause) : options.onFailure));
const OnSuccessAndFailureProto = /*#__PURE__*/ makePrimitiveProto({
	op: "OnSuccessAndFailure",
	[evaluate]: evaluateCont
});
const OnSuccessAndFailureImpl = function(self, onSuccess, onFailure) {
	this[args] = self;
	this[contA] = onSuccess;
	this[contE] = onFailure;
};
OnSuccessAndFailureImpl.prototype = OnSuccessAndFailureProto;
const matchSuccess = function(value, fiber) {
	const handlers = this.payload;
	return fiber.succeedWith(continuationMarksStack ? handlers.onSuccess(value) : internalCall(() => handlers.onSuccess(value)));
};
const makeMatch = (op, onFailure) => {
	const Proto = makePrimitiveProto({
		op,
		[evaluate]: evaluateCont,
		[contA]: matchSuccess,
		[contE]: onFailure
	});
	const MatchImpl = function(self, handlers) {
		this[args] = self;
		this.payload = handlers;
	};
	MatchImpl.prototype = Proto;
	return MatchImpl;
};
const MatchImpl = /*#__PURE__*/ makeMatch("Match", function(cause, fiber) {
	const fail = cause.reasons.find(isFailReason$1);
	if (fail === void 0) return failCause$3(cause);
	const handlers = this.payload;
	return fiber.succeedWith(continuationMarksStack ? handlers.onFailure(fail.error) : internalCall(() => handlers.onFailure(fail.error)));
});
/** @internal */
const matchEffect$2 = /*#__PURE__*/ dual(2, (self, options) => matchCauseEffect$1(self, {
	onFailure: (cause) => {
		const fail = cause.reasons.find(isFailReason$1);
		return fail ? options.onFailure(fail.error) : failCause$3(cause);
	},
	onSuccess: options.onSuccess
}));
/** @internal */
const match = /*#__PURE__*/ dual(2, (self, options) => new MatchImpl(self, options));
/** @internal */
const matchEager = /*#__PURE__*/ dual(2, (self, options) => {
	if (effectIsExit(self)) {
		if (self._tag === "Success") return exitSucceed(options.onSuccess(self.value));
		const error = findError(self.cause);
		if (isFailure$1(error)) return self;
		return exitSucceed(options.onFailure(error.success));
	}
	return match(self, options);
});
/** @internal */
const exit$1 = (self) => effectIsExit(self) ? exitSucceed(self) : exitPrimitive(self);
const exitPrimitive = /*#__PURE__*/ makePrimitive({
	op: "Exit",
	[evaluate](fiber) {
		fiber._stack.push(this);
		return this[args];
	},
	[contA](value, fiber, exit) {
		return fiber.succeedWith(exit ?? exitSucceed(value));
	},
	[contE](cause, fiber, exit) {
		return fiber.succeedWith(exit ?? exitFailCause(cause));
	}
});
/** @internal */
const timeoutOption$1 = /*#__PURE__*/ dual(2, (self, duration) => raceFirst$1(asSome$1(self), as$1(sleep$1(duration), none())));
/** @internal */
const ScopeTypeId = "~effect/Scope";
/** @internal */
const ScopeCloseableTypeId = "~effect/Scope/Closeable";
/** @internal */
const scopeTag = /*#__PURE__*/ Service("effect/Scope");
/** @internal */
const scopeClose = (self, exit_) => withFiber$1((fiber) => {
	fiberEnterUninterruptibleUnsafe(fiber);
	return scopeCloseUnsafe(self, exit_) ?? void_$2;
});
/** @internal */
const scopeCloseUnsafe = (self, exit_) => {
	const state = self.state;
	if (state._tag === "Closed") return;
	self.state = {
		_tag: "Closed",
		exit: exit_
	};
	if (self.parent !== void 0) scopeRemoveFinalizerUnsafe(self.parent, self);
	if (state._tag === "Empty") return;
	if (state.finalizer !== void 0) return runFinalizer(state.finalizer, exit_);
	const finalizers = state.finalizers;
	if (finalizers.size === 1) return runFinalizer(finalizers.values().next().value, exit_);
	return scopeCloseFinalizers(self, finalizers, exit_);
};
const runFinalizer = (finalizer, exit_) => {
	try {
		return finalizer(exit_);
	} catch (defect) {
		return exitDie(defect);
	}
};
const combineFinalizerCause = (exit_, finalizer) => exitIsSuccess(exit_) ? finalizer : catchCause$1(finalizer, (cause) => failCause$3(causeCombine(exit_.cause, cause)));
const scopeCloseFinalizers = /*#__PURE__*/ fnUntraced$1(function* (self, finalizers, exit_) {
	let exits = [];
	const fibers = [];
	const arr = Array.from(finalizers.values());
	const parent = getCurrentFiber();
	for (let i = arr.length - 1; i >= 0; i--) {
		const finalizer = arr[i];
		if (self.strategy === "sequential") exits.push(yield* exit$1(runFinalizer(finalizer, exit_)));
		else fibers.push(forkUnsafe$1(parent, runFinalizer(finalizer, exit_), true, true, "inherit"));
	}
	if (fibers.length > 0) exits = yield* fiberAwaitAll(fibers);
	return yield* exitAsVoidAll(exits);
});
/** @internal */
const scopeFork = (scope, finalizerStrategy) => sync$1(() => scopeForkUnsafe(scope, finalizerStrategy));
/** @internal */
const scopeForkUnsafe = (scope, finalizerStrategy) => {
	const child = makeScope(finalizerStrategy, scope);
	if (scope.state._tag === "Closed") {
		child.state = scope.state;
		return child;
	}
	scopeAddFinalizerUnsafe(scope, child, (exit) => scopeClose(child, exit));
	return child;
};
/** @internal */
const scopeAddFinalizerExit = (scope, finalizer) => {
	return suspend$3(() => {
		if (scope.state._tag === "Closed") return finalizer(scope.state.exit);
		scopeAddFinalizerUnsafe(scope, {}, finalizer);
		return void_$2;
	});
};
/** @internal */
const scopeAddFinalizer = (scope, finalizer) => scopeAddFinalizerExit(scope, constant(finalizer));
/** @internal */
const scopeAddFinalizerUnsafe = (scope, key, finalizer) => {
	if (scope.state._tag === "Empty") scope.state = {
		_tag: "Open",
		finalizerKey: key,
		finalizer,
		finalizers: void 0
	};
	else if (scope.state._tag === "Open") {
		const state = scope.state;
		if (state.finalizer !== void 0) {
			state.finalizers = /* @__PURE__ */ new Map([[state.finalizerKey, state.finalizer]]);
			state.finalizerKey = void 0;
			state.finalizer = void 0;
			state.finalizers.set(key, finalizer);
		} else state.finalizers.set(key, finalizer);
	}
};
/** @internal */
const scopeRemoveFinalizerUnsafe = (scope, key) => {
	if (scope.state._tag !== "Open") return;
	const state = scope.state;
	if (state.finalizerKey === key) scope.state = constScopeEmpty;
	else if (state.finalizers !== void 0) {
		state.finalizers.delete(key);
		if (state.finalizers.size === 0) scope.state = constScopeEmpty;
	}
};
/** @internal */
const scopeMakeUnsafe = (finalizerStrategy) => makeScope(finalizerStrategy, void 0);
const makeScope = (finalizerStrategy = "sequential", parent) => ({
	[ScopeCloseableTypeId]: ScopeCloseableTypeId,
	[ScopeTypeId]: ScopeTypeId,
	strategy: finalizerStrategy,
	parent,
	state: constScopeEmpty
});
const constScopeEmpty = { _tag: "Empty" };
/** @internal */
const scope$1 = scopeTag;
/** @internal */
const provideScope = /*#__PURE__*/ provideService$1(scopeTag);
/** @internal */
const scoped$1 = (self) => withFiber$1((fiber) => {
	const prev = fiber.context;
	const scope = scopeMakeUnsafe();
	fiber.setContext(add(fiber.context, scopeTag, scope));
	onExitUnsafe(fiber, (exit) => {
		fiber.setContext(prev);
		return scopeCloseUnsafe(scope, exit);
	});
	return self;
});
/** @internal */
const scopedWith$1 = (f) => suspend$3(() => {
	const scope = scopeMakeUnsafe();
	return onExit$1(f(scope), (exit) => suspend$3(() => scopeCloseUnsafe(scope, exit) ?? void_$2));
});
/** @internal */
const acquireRelease$1 = (acquire, release, options) => contextWith((context) => uninterruptibleMask$1((restore) => flatMap$2(scope$1, (scope) => tap$1(options?.interruptible ? restore(acquire) : acquire, (a) => scopeAddFinalizerExit(scope, (exit) => provideContext$1(release(a, exit), context))))));
/** @internal */
const addFinalizer$2 = (finalizer) => flatMap$2(scope$1, (scope) => contextWith((context) => scopeAddFinalizerExit(scope, (exit) => provideContext$1(finalizer(exit), context))));
const OnExitImpl = /*#__PURE__*/ function() {
	const Proto = /*#__PURE__*/ makePrimitiveProto({
		op: "OnExit",
		[evaluate](fiber) {
			fiber._stack.push(this);
			return this.effect;
		},
		[contAll](fiber) {
			if (fiber.interruptible && this.interruptible !== true) {
				fiber._stack.push(setInterruptibleTrue);
				fiber.interruptible = false;
			}
		},
		[contA](value, _, exit) {
			exit ??= exitSucceed(value);
			let eff;
			try {
				eff = this.onExit(exit);
			} catch (defect) {
				eff = exitDie(defect);
			}
			return eff ? flatMap$2(eff, (_) => exit) : exit;
		},
		[contE](cause, _, exit) {
			exit ??= exitFailCause(cause);
			let eff;
			try {
				eff = this.onExit(exit);
			} catch (defect) {
				eff = exitDie(defect);
			}
			return eff ? flatMap$2(combineFinalizerCause(exit, eff), (_) => exit) : exit;
		}
	});
	const OnExitImpl = function(effect, onExit, interruptible) {
		this.effect = effect;
		this.onExit = onExit;
		this.interruptible = interruptible;
	};
	OnExitImpl.prototype = Proto;
	return OnExitImpl;
}();
/** @internal */
const onExitPrimitive$1 = (effect, onExit, interruptible) => new OnExitImpl(effect, onExit, interruptible);
/**
* Pushes an exit finalizer for the current `withFiber` evaluation. Only call inside `withFiber`.
* @internal
*/
const onExitUnsafe = (fiber, f) => {
	fiber._stack.push(new OnExitImpl(void 0, f, void 0));
};
/** @internal */
const onExit$1 = /*#__PURE__*/ dual(2, onExitPrimitive$1);
/** @internal */
const ensuring$1 = /*#__PURE__*/ dual(2, (self, finalizer) => onExit$1(self, (_) => finalizer));
/** @internal */
const onExitFilter = /*#__PURE__*/ dual(3, (self, filter, f) => onExit$1(self, (exit) => {
	const b = filter(exit);
	return isFailure$1(b) ? void_$2 : f(b.success, exit);
}));
/** @internal */
const onError$1 = /*#__PURE__*/ dual(2, (self, f) => onExitFilter(self, exitFilterCause, f));
/** @internal */
const interrupt$1 = /*#__PURE__*/ withFiber$1((fiber) => failCause$3(causeInterrupt(fiber.id)));
/** @internal */
const uninterruptible$1 = (self) => withFiber$1((fiber) => {
	if (!fiber.interruptible) return self;
	fiber.interruptible = false;
	fiber._stack.push(setInterruptibleTrue);
	return self;
});
const setInterruptible = /*#__PURE__*/ makePrimitive({
	op: "SetInterruptible",
	[contAll](fiber) {
		fiber.interruptible = this[args];
		if (fiber._interruptedCause && fiber.interruptible) return () => failCause$3(fiber._interruptedCause);
	}
});
const setInterruptibleTrue = /*#__PURE__*/ setInterruptible(true);
const setInterruptibleFalse = /*#__PURE__*/ setInterruptible(false);
const setFiberInterruptible = (fiber) => {
	fiber.interruptible = true;
	fiber._stack.push(setInterruptibleFalse);
	if (fiber._interruptedCause) return failCause$3(fiber._interruptedCause);
};
/**
* Makes the current fiber uninterruptible for the returned effect without an
* extra primitive. Call only within `withFiber`.
*
* @internal
*/
const fiberEnterUninterruptibleUnsafe = (fiber) => {
	const impl = fiber;
	if (!impl.interruptible) return;
	impl.interruptible = false;
	impl._stack.push(setInterruptibleTrue);
};
/** @internal */
const interruptible = (self) => withFiber$1((fiber) => {
	if (fiber.interruptible) return self;
	return setFiberInterruptible(fiber) ?? self;
});
/** @internal */
const uninterruptibleMask$1 = (f) => withFiber$1((fiber) => {
	if (!fiber.interruptible) return f(identity);
	fiber.interruptible = false;
	fiber._stack.push(setInterruptibleTrue);
	return f(interruptible);
});
/** @internal */
const whileLoop$1 = /*#__PURE__*/ makePrimitive({
	op: "While",
	[contA](value, fiber) {
		this[args].step(value);
		if (this[args].while()) {
			fiber._stack.push(this);
			return this[args].body();
		}
		return exitVoid;
	},
	[evaluate](fiber) {
		if (this[args].while()) {
			fiber._stack.push(this);
			return this[args].body();
		}
		return exitVoid;
	}
});
/** @internal */
const forEach$2 = /*#__PURE__*/ dual((args) => typeof args[1] === "function", (iterable, f, options) => suspend$3(() => {
	const concurrency = resolveConcurrency(options?.concurrency);
	if (concurrency === 1) return forEachSequential(iterable, f, options);
	const items = fromIterable$1(iterable);
	let length = items.length;
	if (length === 0) return options?.discard ? void_$2 : succeed$5([]);
	const out = options?.discard ? void 0 : new Array(length);
	const eff = forEachConcurrent({
		f,
		out
	}, items, { concurrency });
	return eff ? as$1(eff, out) : succeed$5(out);
}));
const forEachSequential = (iterable, f, options) => suspend$3(() => {
	const out = options?.discard ? void 0 : [];
	const iterator = iterable[Symbol.iterator]();
	let state = iterator.next();
	let index = 0;
	return as$1(whileLoop$1({
		while: () => !state.done,
		body: () => f(state.value, index++),
		step: (b) => {
			if (out) out.push(b);
			state = iterator.next();
		}
	}), out);
});
/** @internal */
const resolveConcurrency = (concurrency) => concurrency === "unbounded" ? Number.POSITIVE_INFINITY : Math.max(1, concurrency ?? 1);
/** @internal */
const iterateEager = () => (options) => {
	const onItem = options.onItem;
	const step = options.step;
	const resumeSequential = (state, items, index, end, effect) => flatMap$2(exit$1(effect), (itemExit) => step(state, items[index], itemExit, index) ?? runSequential(state, items, index + 1, end) ?? void_$2);
	const runSequential = (state, items, index = 0, end = items.length) => {
		for (; index < end; index++) {
			const item = items[index];
			const effect = onItem(state, item, index);
			if (!effectIsExit(effect)) return resumeSequential(state, items, index, end, effect);
			const terminal = step(state, item, effect, index);
			if (terminal) return terminal._tag === "Failure" ? terminal : void 0;
		}
	};
	return runSequential;
};
const iterateConcurrentImpl = (options) => {
	const onItem = options.onItem;
	const step = options.step;
	return (state, items, opts) => {
		let index = 0;
		const end = opts.end ?? items.length;
		const concurrency = opts.concurrency;
		let done = false;
		let parentFiber;
		let fibers;
		let resume;
		let terminal;
		let effect;
		const failDefect = (error) => {
			const defect = exitDie(error);
			terminal = defect;
			done = true;
			return fibers && fibers.size > 0 ? flatMap$2(uninterruptible$1(fiberInterruptAll(Array.from(fibers))), () => terminal ?? defect) : defect;
		};
		const go = () => {
			let paused = false;
			for (; !terminal && index < end; index++) {
				const item = items[index];
				const eff = effect ?? onItem(state, item, index);
				if (effectIsExit(eff)) {
					terminal = step(state, item, eff, index);
					if (terminal) break;
				} else if (!parentFiber) return callback$2((cb) => {
					parentFiber = getCurrentFiber();
					fibers = /* @__PURE__ */ new Set();
					effect = eff;
					resume = cb;
					let result;
					try {
						result = go();
					} catch (error) {
						return cb(failDefect(error));
					}
					if (result) return cb(result);
					return suspend$3(() => {
						terminal ??= exitVoid;
						return flatMap$2(fibers ? fiberInterruptAll(fibers) : void_$2, () => terminal?._tag === "Failure" ? terminal : void_$2);
					});
				});
				else {
					effect = void 0;
					const fiber = forkUnsafe$1(parentFiber, eff, true, true, "inherit");
					if (fiber._exit) {
						terminal = step(state, item, fiber._exit, index);
						if (terminal) break;
						continue;
					}
					fibers.add(fiber);
					const currentIndex = index;
					fiber.addObserver((exit) => {
						fibers.delete(fiber);
						try {
							if (terminal) {
								if (exit._tag === "Failure") {
									const reasons = exit.cause.reasons.filter((reason) => reason._tag !== "Interrupt");
									if (reasons.length > 0) {
										const cause = causeFromReasons(reasons);
										terminal = exitFailCause(terminal._tag === "Failure" ? causeCombine(terminal.cause, cause) : cause);
									}
								}
							} else {
								const result = step(state, item, exit, currentIndex);
								if (result) {
									terminal = result;
									go();
								}
							}
							if (paused) {
								const eff = go();
								if (eff) resume(eff);
							} else if (done && fibers.size === 0) resume(terminal ?? void_$2);
						} catch (error) {
							resume(failDefect(error));
						}
					});
					if (fibers.size < concurrency) continue;
					paused = true;
					index++;
					return;
				}
			}
			done = true;
			if (terminal) {
				if (fibers && fibers.size > 0) {
					const annotations = fiberStackAnnotations(parentFiber);
					fibers.forEach((f) => f.interruptUnsafe(parentFiber.id, annotations));
					return;
				}
				if (resume || terminal._tag === "Failure") return terminal;
			} else if (resume) {
				if (!fibers) return exitVoid;
				else if (fibers.size === 0) resume(void_$2);
			}
		};
		return go();
	};
};
/** @internal */
const iterateConcurrent = () => (options) => iterateConcurrentImpl(options);
const forEachConcurrent = /*#__PURE__*/ iterateConcurrentImpl({
	onItem(state, item, index) {
		return state.f(item, index);
	},
	step(state, _, exit, index) {
		if (exit._tag === "Failure") return exit;
		else if (state.out) state.out[index] = exit.value;
	}
});
/** @internal */
const forkUnsafe$1 = (parent, effect, immediate = false, daemon = false, uninterruptible = false) => {
	const parentRuntime = parent;
	const interruptible = uninterruptible === "inherit" ? parentRuntime.interruptible : !uninterruptible;
	const child = new FiberImpl(parentRuntime.context, interruptible);
	if (!daemon) {
		parentRuntime.children().add(child);
		child._parent = parentRuntime;
	}
	if (immediate) child.evaluate(effect);
	else {
		child._asyncContext = captureAsyncContext();
		parentRuntime.currentDispatcher.scheduleTask(() => child.evaluate(effect), 0);
	}
	return child;
};
/** @internal */
const forkIn$1 = /*#__PURE__*/ dual((args) => isEffect$1(args[0]), (self, scope, options) => withFiber$1((parent) => {
	const fiber = forkUnsafe$1(parent, self, options?.startImmediately, true, options?.uninterruptible);
	if (!fiber._exit) {
		if (scope.state._tag !== "Closed") {
			const key = {};
			const finalizer = () => withFiberId((interruptor) => interruptor === fiber.id ? void_$2 : fiberInterrupt(fiber));
			scopeAddFinalizerUnsafe(scope, key, finalizer);
			fiber.addObserver(() => scopeRemoveFinalizerUnsafe(scope, key));
		} else fiber.interruptUnsafe(parent.id, fiberStackAnnotations(parent));
	}
	return succeed$5(fiber);
}));
/** @internal */
const forkScoped$1 = /*#__PURE__*/ dual((args) => isEffect$1(args[0]), (self, options) => flatMap$2(scope$1, (scope) => forkIn$1(self, scope, options)));
/** @internal */
const runForkWith$1 = (context) => (effect, options) => {
	const fiber = new FiberImpl(options?.scheduler ? add(context, Scheduler, options.scheduler) : context, options?.uninterruptible !== true);
	fiber.evaluate(effect);
	if (fiber._exit) return fiber;
	if (options?.signal) {
		if (options.signal.aborted) fiber.interruptUnsafe();
		else {
			const abort = () => fiber.interruptUnsafe();
			options.signal.addEventListener("abort", abort, { once: true });
			fiber.addObserver(() => options.signal.removeEventListener("abort", abort));
		}
	}
	if (options?.onFiberStart) options.onFiberStart(fiber);
	return fiber;
};
/** @internal */
const fiberRunIn = /*#__PURE__*/ dual(2, (self, scope) => {
	if (self._exit) return self;
	else if (scope.state._tag === "Closed") {
		self.interruptUnsafe(self.id);
		return self;
	}
	scopeRemoveFinalizerUnsafe(scope, self);
	scopeAddFinalizerUnsafe(scope, self, () => fiberInterrupt(self));
	self.addObserver(() => scopeRemoveFinalizerUnsafe(scope, self));
	return self;
});
/** @internal */
const runFork$1 = /*#__PURE__*/ runForkWith$1(/*#__PURE__*/ empty$8());
/** @internal */
const runCallbackWith$1 = (context) => {
	const runFork = runForkWith$1(context);
	return (effect, options) => {
		const fiber = runFork(effect, options);
		if (options?.onExit) fiber.addObserver(options.onExit);
		return (interruptor) => {
			return fiber.interruptUnsafe(interruptor);
		};
	};
};
/** @internal */
const runCallback$1 = /*#__PURE__*/ runCallbackWith$1(/*#__PURE__*/ empty$8());
/** @internal */
const runPromiseExitWith$1 = (context) => {
	const runFork = runForkWith$1(context);
	return (effect, options) => {
		const fiber = runFork(effect, options);
		return new Promise((resolve) => {
			fiber.addObserver((exit) => resolve(exit));
		});
	};
};
/** @internal */
const runPromiseExit$1 = /*#__PURE__*/ runPromiseExitWith$1(/*#__PURE__*/ empty$8());
/** @internal */
const runPromiseWith$1 = (context) => {
	const runPromiseExit = runPromiseExitWith$1(context);
	return (effect, options) => runPromiseExit(effect, options).then((exit) => {
		if (exit._tag === "Failure") throw causeSquash(exit.cause);
		return exit.value;
	});
};
/** @internal */
const runPromise$1 = /*#__PURE__*/ runPromiseWith$1(/*#__PURE__*/ empty$8());
/** @internal */
const runSyncExitWith$1 = (context) => {
	const runFork = runForkWith$1(context);
	return (effect) => {
		if (effectIsExit(effect)) return effect;
		const scheduler = new MixedScheduler("sync");
		const fiber = runFork(effect, { scheduler });
		fiber._dispatcher?.flush();
		return fiber._exit ?? exitDie(new AsyncFiberError(fiber));
	};
};
/** @internal */
const runSyncExit$1 = /*#__PURE__*/ runSyncExitWith$1(/*#__PURE__*/ empty$8());
/** @internal */
const runSyncWith$1 = (context) => {
	const runSyncExit = runSyncExitWith$1(context);
	return (effect) => {
		const exit = runSyncExit(effect);
		if (exit._tag === "Failure") throw causeSquash(exit.cause);
		return exit.value;
	};
};
/** @internal */
const runSync$2 = /*#__PURE__*/ runSyncWith$1(/*#__PURE__*/ empty$8());
const succeedTrue = /*#__PURE__*/ succeed$5(true);
const succeedFalse = /*#__PURE__*/ succeed$5(false);
var Latch = class {
	waiters = [];
	scheduled = void 0;
	_isOpen;
	constructor(isOpen) {
		this._isOpen = isOpen;
	}
	scheduleUnsafe(fiber) {
		if (this.waiters.length === 0) return succeedTrue;
		if (this.scheduled === void 0) {
			this.scheduled = this.waiters;
			fiber.currentDispatcher.scheduleTask(this.flushScheduled, 0);
		} else for (let i = 0; i < this.waiters.length; i++) this.scheduled.push(this.waiters[i]);
		this.waiters = [];
		return succeedTrue;
	}
	flushScheduled = () => {
		if (this.scheduled === void 0) return;
		const waiters = this.scheduled;
		this.scheduled = void 0;
		for (let i = 0; i < waiters.length; i++) waiters[i](exitVoid);
	};
	flushWaiters() {
		const waiters = this.waiters;
		this.waiters = [];
		this.flushScheduled();
		for (let i = 0; i < waiters.length; i++) waiters[i](exitVoid);
	}
	open = /*#__PURE__*/ withFiber$1((fiber) => {
		if (this._isOpen) return succeedFalse;
		this._isOpen = true;
		return this.scheduleUnsafe(fiber);
	});
	release = /*#__PURE__*/ withFiber$1((fiber) => this._isOpen ? succeedFalse : this.scheduleUnsafe(fiber));
	openUnsafe() {
		if (this._isOpen) return false;
		this._isOpen = true;
		this.flushWaiters();
		return true;
	}
	await = /*#__PURE__*/ callback$2((resume) => {
		if (this._isOpen) return resume(void_$2);
		this.waiters.push(resume);
		return sync$1(() => {
			let index = this.waiters.indexOf(resume);
			if (index !== -1) this.waiters.splice(index, 1);
			else if (this.scheduled !== void 0) {
				index = this.scheduled.indexOf(resume);
				if (index !== -1) this.scheduled.splice(index, 1);
			}
		});
	});
	closeUnsafe() {
		if (!this._isOpen) return false;
		this._isOpen = false;
		return true;
	}
	close = /*#__PURE__*/ sync$1(() => this.closeUnsafe());
	whenOpen = (self) => flatMap$2(this.await, () => self);
	isOpen() {
		return this._isOpen;
	}
};
/** @internal */
const makeLatchUnsafe = (open) => new Latch(open ?? false);
const bigint0$2 = /*#__PURE__*/ BigInt(0);
const NoopSpanProto = {
	_tag: "Span",
	spanId: "noop",
	traceId: "noop",
	sampled: false,
	status: {
		_tag: "Ended",
		startTime: bigint0$2,
		endTime: bigint0$2,
		exit: exitVoid
	},
	attributes: /*#__PURE__*/ new Map(),
	links: [],
	kind: "internal",
	attribute() {},
	event() {},
	end() {},
	addLinks() {}
};
/** @internal */
const noopSpan = (options) => Object.assign(Object.create(NoopSpanProto), options);
const filterDisablePropagation = (span) => {
	if (!span) return none();
	return get$4(span.annotations, DisablePropagation) ? span._tag === "Span" ? filterDisablePropagation(getOrUndefined$1(span.parent)) : none() : some(span);
};
/** @internal */
const makeSpanUnsafe = (fiber, name, options) => {
	const disablePropagation = !fiber.cache.tracerEnabled || options?.annotations && get$4(options.annotations, DisablePropagation);
	const parent = options?.parent !== void 0 ? some(options.parent) : options?.root ? none() : filterDisablePropagation(fiber.cache.span);
	let span;
	if (disablePropagation) span = noopSpan({
		name,
		parent,
		annotations: add(options?.annotations ?? empty$8(), DisablePropagation, true)
	});
	else {
		const tracer = fiber.cache.tracer ?? nativeTracer;
		const clock = fiber.getRef(ClockRef);
		const timingEnabled = fiber.getRef(TracerTimingEnabled);
		const annotationsFromEnv = fiber.getRef(TracerSpanAnnotations);
		const linksFromEnv = fiber.getRef(TracerSpanLinks);
		const level = options?.level ?? fiber.getRef(CurrentTraceLevel);
		const links = options?.links !== void 0 ? [...linksFromEnv, ...options.links] : linksFromEnv.length === 0 ? [] : linksFromEnv.slice();
		span = tracer.span({
			name,
			parent,
			annotations: options?.annotations ?? empty$8(),
			links,
			startTime: timingEnabled ? clock.currentTimeNanosUnsafe() : bigint0$2,
			kind: options?.kind ?? "internal",
			root: options?.root ?? false,
			sampled: options?.sampled ?? (isSome(parent) && parent.value.sampled === false ? false : !isLogLevelGreaterThan(fiber.getRef(MinimumTraceLevel), level))
		});
		for (const key in annotationsFromEnv) span.attribute(key, annotationsFromEnv[key]);
		if (options?.attributes !== void 0) for (const key in options.attributes) span.attribute(key, options.attributes[key]);
	}
	return span;
};
/** @internal */
const makeSpanScoped$1 = (name, options) => uninterruptible$1(withFiber$1((fiber) => {
	const scope = getUnsafe$1(fiber.context, scopeTag);
	const span = makeSpanUnsafe(fiber, name, options ?? {});
	const clock = fiber.getRef(ClockRef);
	const timingEnabled = fiber.getRef(TracerTimingEnabled);
	return as$1(scopeAddFinalizerExit(scope, (exit) => endSpan(span, exit, clock, timingEnabled)), span);
}));
const provideSpanStackFrame = (name, stack) => {
	stack = typeof stack === "function" ? stack : constUndefined;
	return updateService(CurrentStackFrame, (parent) => ({
		name,
		stack,
		parent
	}));
};
/** @internal */
const endSpan = (span, exit, clock, timingEnabled) => sync$1(() => {
	if (span.status._tag === "Ended") return;
	span.end(timingEnabled ? clock.currentTimeNanosUnsafe() : bigint0$2, exit);
});
/** @internal */
const useSpan = (name, ...args) => {
	const options = args.length === 1 ? void 0 : args[0];
	const evaluate = args[args.length - 1];
	return withFiber$1((fiber) => {
		const span = makeSpanUnsafe(fiber, name, options);
		const clock = fiber.getRef(ClockRef);
		const timingEnabled = fiber.getRef(TracerTimingEnabled);
		onExitUnsafe(fiber, (exit) => endSpan(span, exit, clock, timingEnabled));
		return evaluate(span);
	});
};
const provideParentSpan = /*#__PURE__*/ provideService$1(ParentSpan);
/** @internal */
const withParentSpan$1 = function() {
	const dataFirst = isEffect$1(arguments[0]);
	const span = dataFirst ? arguments[1] : arguments[0];
	let options = dataFirst ? arguments[2] : arguments[1];
	let provideStackFrame = identity;
	if (span._tag === "Span") {
		options = addSpanStackTrace(options);
		provideStackFrame = provideSpanStackFrame(span.name, options?.captureStackTrace);
	}
	if (dataFirst) return provideParentSpan(provideStackFrame(arguments[0]), span);
	return (self) => provideParentSpan(provideStackFrame(self), span);
};
/** @internal */
const withSpan$1 = function() {
	const dataFirst = typeof arguments[0] !== "string";
	const name = dataFirst ? arguments[1] : arguments[0];
	const traceOptions = addSpanStackTrace(arguments[2]);
	if (dataFirst) {
		const self = arguments[0];
		return useSpan(name, arguments[2], (span) => withParentSpan$1(self, span, traceOptions));
	}
	const fnArg = typeof arguments[1] === "function" ? arguments[1] : void 0;
	const options = fnArg ? void 0 : arguments[1];
	return (self, ...args) => useSpan(name, fnArg ? fnArg(...args) : options, (span) => withParentSpan$1(self, span, traceOptions));
};
/** @internal */
const annotateCurrentSpan$1 = (...args) => withFiber$1((fiber) => {
	const span = fiber.currentSpanLocal;
	if (span) {
		if (args.length === 1) for (const [key, value] of Object.entries(args[0])) span.attribute(key, value);
		else span.attribute(args[0], args[1]);
	}
	return void_$2;
});
/** @internal */
const currentSpan$1 = /*#__PURE__*/ withFiber$1((fiber) => {
	const span = fiber.currentSpanLocal;
	return span ? succeed$5(span) : fail$5(new NoSuchElementError());
});
/** @internal */
const ClockRef = /*#__PURE__*/ Reference("effect/Clock", { defaultValue: () => new ClockImpl() });
const MAX_TIMER_MILLIS = 2 ** 31 - 1;
var ClockImpl = class {
	currentTimeMillisUnsafe() {
		return Date.now();
	}
	currentTimeMillis = /*#__PURE__*/ sync$1(() => this.currentTimeMillisUnsafe());
	currentTimeNanosUnsafe() {
		return wallTimeNanos();
	}
	currentTimeNanos = /*#__PURE__*/ sync$1(() => this.currentTimeNanosUnsafe());
	monotonicTimeNanosUnsafe() {
		return monotonicNowNanos();
	}
	monotonicTimeNanos = /*#__PURE__*/ sync$1(() => this.monotonicTimeNanosUnsafe());
	sleep(duration) {
		return this.sleepMillis(toMillis(duration));
	}
	sleepMillis(millis) {
		if (millis <= 0) return yieldNow;
		else if (!Number.isFinite(millis)) return never;
		return callback$2((resume) => {
			const continuation = millis > MAX_TIMER_MILLIS ? this.sleepMillis(millis - MAX_TIMER_MILLIS) : void_$2;
			const handle = setTimeout(() => resume(continuation), Math.min(millis, MAX_TIMER_MILLIS));
			return sync$1(() => clearTimeout(handle));
		});
	}
};
const nanosPerMilli = /*#__PURE__*/ BigInt(1e6);
const monotonicNowNanos = /*#__PURE__*/ function() {
	const processHrtime = globalThis.process?.hrtime;
	if (typeof processHrtime?.bigint === "function") return () => processHrtime.bigint();
	if (typeof performance !== "undefined" && typeof performance.now === "function") return () => BigInt(Math.round(performance.now() * 1e6));
	let previous = /*#__PURE__*/ BigInt(0);
	return () => {
		const current = BigInt(Date.now()) * nanosPerMilli;
		if (current > previous) previous = current;
		return previous;
	};
}();
const wallTimeNanos = /*#__PURE__*/ function() {
	const reanchorThresholdNanos = /*#__PURE__*/ BigInt(1e9);
	let origin;
	return () => {
		const monotonic = monotonicNowNanos();
		const wall = BigInt(Date.now()) * nanosPerMilli;
		if (origin === void 0) origin = wall - monotonic;
		else {
			const projected = origin + monotonic;
			if ((wall > projected ? wall - projected : projected - wall) > reanchorThresholdNanos) origin = wall - monotonic;
		}
		return origin + monotonic;
	};
}();
/** @internal */
const clockWith$1 = (f) => withFiber$1((fiber) => f(fiber.getRef(ClockRef)));
/** @internal */
const sleep$1 = (duration) => clockWith$1((clock) => clock.sleep(fromInputUnsafe$1(duration)));
/** @internal */
const currentTimeMillis$1 = /*#__PURE__*/ clockWith$1((clock) => clock.currentTimeMillis);
/** @internal */
const AsyncFiberErrorTypeId = "~effect/Cause/AsyncFiberError";
/** @internal */
var AsyncFiberError = class extends (/*#__PURE__*/ TaggedError$1("AsyncFiberError")) {
	[AsyncFiberErrorTypeId] = AsyncFiberErrorTypeId;
	constructor(fiber) {
		super({
			message: "An asynchronous Effect was executed with Effect.runSync",
			fiber
		});
	}
};
/** @internal */
const UnknownErrorTypeId = "~effect/Cause/UnknownError";
/** @internal */
var UnknownError$1 = class extends (/*#__PURE__*/ TaggedError$1("UnknownError")) {
	[UnknownErrorTypeId] = UnknownErrorTypeId;
	constructor(cause, message) {
		super({
			message,
			cause
		});
	}
};
/** @internal */
const ConsoleRef = /*#__PURE__*/ Reference("effect/Console", { defaultValue: () => globalThis.console });
/** @internal */
const logLevelToOrder = (level) => {
	switch (level) {
		case "All": return Number.MIN_SAFE_INTEGER;
		case "Fatal": return 5e4;
		case "Error": return 4e4;
		case "Warn": return 3e4;
		case "Info": return 2e4;
		case "Debug": return 1e4;
		case "Trace": return 0;
		case "None": return Number.MAX_SAFE_INTEGER;
	}
};
/** @internal */
const isLogLevelGreaterThan = /*#__PURE__*/ isGreaterThan$1(/* @__PURE__ */ mapInput(Number$4, logLevelToOrder));
/** @internal */
const CurrentLoggers$1 = /*#__PURE__*/ Reference("effect/Logger/CurrentLoggers", { defaultValue: () => /* @__PURE__ */ new Set([defaultLogger, tracerLogger$1]) });
/** @internal */
const LogToStderr = /*#__PURE__*/ Reference("effect/Logger/LogToStderr", { defaultValue: constFalse });
const LoggerProto = {
	["~effect/Logger"]: {
		_Message: identity,
		_Output: identity
	},
	pipe() {
		return pipeArguments(this, arguments);
	}
};
/** @internal */
const loggerMake = (log) => {
	const self = Object.create(LoggerProto);
	self.log = log;
	return self;
};
/**
* Sanitize a given string by replacing spaces, equal signs, and double quotes
* with underscores.
*
* @internal
*/
const formatLabel = (key) => key.replace(/[\s="]/g, "_");
/**
* Formats a log span into a `<label>=<value>ms` string.
*
* @internal
*/
const formatLogSpan = (self, now) => {
	return `${formatLabel(self[0])}=${now - self[1]}ms`;
};
/** @internal */
const logWithLevel = (level) => (...message) => {
	let cause = void 0;
	for (let i = 0, len = message.length; i < len; i++) {
		const msg = message[i];
		if (isCause(msg)) {
			if (cause) message.splice(i, 1);
			else message = message.slice(0, i).concat(message.slice(i + 1));
			cause = cause ? causeFromReasons(cause.reasons.concat(msg.reasons)) : msg;
			i--;
		}
	}
	if (cause === void 0) cause = causeEmpty;
	return withFiber$1((fiber) => {
		const logLevel = level ?? fiber.cache.logLevel;
		if (isLogLevelGreaterThan(fiber.cache.minimumLogLevel, logLevel)) return void_$2;
		const clock = fiber.getRef(ClockRef);
		const loggers = fiber.getRef(CurrentLoggers$1);
		if (loggers.size > 0) {
			const date = new Date(clock.currentTimeMillisUnsafe());
			for (const logger of loggers) logger.log({
				cause,
				fiber,
				date,
				logLevel,
				message
			});
		}
		return void_$2;
	});
};
const colors = {
	bold: "1",
	red: "31",
	green: "32",
	yellow: "33",
	blue: "34",
	cyan: "36",
	white: "37",
	gray: "90",
	black: "30",
	bgBrightRed: "101"
};
colors.gray, colors.blue, colors.green, colors.yellow, colors.red, colors.bgBrightRed, colors.black;
const defaultDateFormat = (date) => `${date.getHours().toString().padStart(2, "0")}:${date.getMinutes().toString().padStart(2, "0")}:${date.getSeconds().toString().padStart(2, "0")}.${date.getMilliseconds().toString().padStart(3, "0")}`;
/** @internal */
const defaultLogger = /*#__PURE__*/ loggerMake(({ cause, date, fiber, logLevel, message }) => {
	const message_ = Array.isArray(message) ? message.slice() : [message];
	if (cause.reasons.length > 0) message_.push(causePretty(cause));
	const now = date.getTime();
	const spans = fiber.getRef(CurrentLogSpans);
	let spanString = "";
	for (const span of spans) spanString += ` ${formatLogSpan(span, now)}`;
	const annotations = fiber.getRef(CurrentLogAnnotations);
	if (Object.keys(annotations).length > 0) message_.push(annotations);
	const console = fiber.getRef(ConsoleRef);
	(fiber.getRef(LogToStderr) ? console.error : console.log)(`[${defaultDateFormat(date)}] ${logLevel.toUpperCase()} (#${fiber.id})${spanString}:`, ...message_);
});
/** @internal */
const tracerLogger$1 = /*#__PURE__*/ loggerMake(({ cause, fiber, logLevel, message }) => {
	const clock = fiber.getRef(ClockRef);
	const annotations = fiber.getRef(CurrentLogAnnotations);
	const span = fiber.cache.span;
	if (span === void 0 || span._tag === "ExternalSpan") return;
	const attributes = {};
	for (const [key, value] of Object.entries(annotations)) assignProperty(attributes, key, value);
	attributes["effect.fiberId"] = fiber.id;
	attributes["effect.logLevel"] = logLevel.toUpperCase();
	if (cause.reasons.length > 0) attributes["effect.cause"] = causePretty(cause);
	span.event(toStringUnknown(Array.isArray(message) && message.length === 1 ? message[0] : message), clock.currentTimeNanosUnsafe(), attributes);
});
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Cause.js
/**
* Narrows a `Reason` to `Fail`.
*
* **When to use**
*
* Use as a predicate for `Array.filter` to pick out typed `Fail` reasons when
* iterating over `cause.reasons`.
*
* **Example** (Filtering fail reasons)
*
* ```ts import.meta.vitest
* import { Cause } from "effect"
*
* const cause = Cause.fail("error")
* const fails = cause.reasons.filter(Cause.isFailReason)
* fails[0].error // => "error"
* ```
*
* @see {@link isDieReason} — narrow to `Die`
* @see {@link isInterruptReason} — narrow to `Interrupt`
*
* @stability stable
* @category guards
* @since 4.0.0
*/
const isFailReason = isFailReason$1;
/**
* Narrows a `Reason` to `Die`.
*
* **When to use**
*
* Use as a predicate for `Array.filter` to pick out `Die` (defect) reasons when
* iterating over `cause.reasons`.
*
* **Example** (Filtering die reasons)
*
* ```ts import.meta.vitest
* import { Cause } from "effect"
*
* const cause = Cause.die("defect")
* const dies = cause.reasons.filter(Cause.isDieReason)
* dies[0].defect // => "defect"
* ```
*
* @see {@link isFailReason} — narrow to `Fail`
* @see {@link isInterruptReason} — narrow to `Interrupt`
*
* @stability stable
* @category guards
* @since 4.0.0
*/
const isDieReason = isDieReason$1;
/**
* Creates a `Cause` from an array of `Reason` values.
*
* **When to use**
*
* Use when you already have individual reasons (e.g. from filtering or
* transforming another cause's `reasons` array) and need to wrap them back
* into a `Cause`.
*
* **Details**
*
* - Returns a new `Cause`.
* - An empty array produces a cause equivalent to `empty`.
*
* **Gotchas**
*
* The `reasons` array is stored as provided. Treat the array as immutable
* after passing it to this function.
*
* **Example** (Building a cause from reasons)
*
* ```ts import.meta.vitest
* import { Cause } from "effect"
*
* const reasons = [
*   Cause.makeFailReason("err1"),
*   Cause.makeFailReason("err2")
* ]
* Cause.fromReasons(reasons) // => Cause.combine(Cause.fail("err1"), Cause.fail("err2"))
* ```
*
* @see {@link combine} — merge two existing causes
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const fromReasons = causeFromReasons;
/**
* Creates a `Cause` containing a single `Fail` reason with the
* given typed error.
*
* **When to use**
*
* Use to construct a cause from an expected typed error.
*
* **Example** (Creating a fail cause)
*
* ```ts import.meta.vitest
* import { Cause } from "effect"
*
* Cause.fail("Something went wrong") // => Cause.fromReasons([Cause.makeFailReason("Something went wrong")])
* ```
*
* @see {@link die} — for untyped defects
* @see {@link interrupt} — for fiber interruptions
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const fail$4 = causeFail;
/**
* Creates a `Cause` containing a single `Die` reason with the
* given defect.
*
* **When to use**
*
* Use to construct a cause from an untyped defect or unexpected thrown value.
*
* **Example** (Creating a die cause)
*
* ```ts import.meta.vitest
* import { Cause } from "effect"
*
* Cause.die("Unexpected") // => Cause.fromReasons([Cause.makeDieReason("Unexpected")])
* ```
*
* @see {@link fail} — for typed errors
* @see {@link interrupt} — for fiber interruptions
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const die$1 = causeDie;
/**
* Creates a standalone `Fail` reason (not wrapped in a `Cause`).
*
* **When to use**
*
* Use when constructing a standalone typed failure reason for
* {@link fromReasons} or direct comparison.
*
* **Example** (Creating a Fail reason)
*
* ```ts import.meta.vitest
* import { Cause } from "effect"
*
* Cause.makeFailReason("error") // => Cause.fail("error").reasons[0]
* ```
*
* @see {@link makeDieReason} — create a `Die` reason
* @see {@link makeInterruptReason} — create an `Interrupt` reason
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const makeFailReason = (error) => new Fail(error);
/**
* Creates a standalone `Die` reason (not wrapped in a `Cause`).
*
* **When to use**
*
* Use when constructing a standalone defect reason for {@link fromReasons} or
* direct comparison.
*
* **Example** (Creating a Die reason)
*
* ```ts import.meta.vitest
* import { Cause } from "effect"
*
* Cause.makeDieReason("bug") // => Cause.die("bug").reasons[0]
* ```
*
* @see {@link makeFailReason} — create a `Fail` reason
* @see {@link makeInterruptReason} — create an `Interrupt` reason
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const makeDieReason = (defect) => new Die(defect);
/**
* Returns `true` if every reason in the cause is an `Interrupt` (and
* there is at least one reason).
*
* **When to use**
*
* Use when you need to detect failures caused only by interruption.
*
* **Example** (Checking interrupt-only causes)
*
* ```ts import.meta.vitest
* import { Cause } from "effect"
*
* Cause.hasInterruptsOnly(Cause.interrupt(123)) // => true
* Cause.hasInterruptsOnly(Cause.fail("error")) // => false
* Cause.hasInterruptsOnly(Cause.empty) // => false
* ```
*
* @see {@link hasInterrupts} — `true` if the cause contains *any* interrupts
*
* @stability stable
* @category predicates
* @since 4.0.0
*/
const hasInterruptsOnly = hasInterruptsOnly$1;
/**
* Transforms the typed error values inside a `Cause` using the
* provided function. Only `Fail` reasons are affected; `Die` and `Interrupt`
* reasons pass through unchanged.
*
* **When to use**
*
* Use to transform expected typed failures while preserving defects and
* interruptions unchanged.
*
* **Details**
*
* If at least one `Fail` reason exists, this returns a new `Cause`
* containing the mapped failures. If the cause has no `Fail` reasons, the
* original cause is returned unchanged.
*
* **Example** (Mapping errors to uppercase)
*
* ```ts import.meta.vitest
* import { Cause } from "effect"
*
* const cause = Cause.fail("error")
* const mapped = Cause.map(cause, (e) => e.toUpperCase())
* const reason = mapped.reasons[0]
* if (Cause.isFailReason(reason)) {
*   reason.error // => "ERROR"
* }
* ```
*
* @stability stable
* @category mapping
* @since 2.0.0
*/
const map$4 = causeMap;
/**
* Returns the first typed error value `E` from a cause wrapped in
* `Option.some`, or `Option.none` if no `Fail` reason exists.
*
* **When to use**
*
* Use when you need the first typed error value from a `Cause` as an `Option`,
* discarding the original cause.
*
* **Example** (Extracting an error as Option)
*
* ```ts import.meta.vitest
* import { Cause, Option } from "effect"
*
* Cause.findErrorOption(Cause.fail("error")) // => Option.some("error")
* Cause.findErrorOption(Cause.die("defect")) // => Option.none()
* ```
*
* @see {@link findError} — `Result`-based variant
*
* @stability stable
* @category filtering
* @since 4.0.0
*/
const findErrorOption = findErrorOption$1;
/**
* Returns a `Result` whose success value is the set of defined fiber IDs from
* the cause's `Interrupt` reasons. If the cause has no `Interrupt`
* reason, the failure value is the original cause.
*
* **When to use**
*
* Use when you need absence of interrupt reasons to fail with the original
* cause.
*
* **Gotchas**
*
* Interrupt reasons without a `fiberId` still count as interrupts, so the
* function succeeds with an empty `Set` when every interrupt reason has an
* undefined fiber ID.
*
* **Example** (Extracting interruptors with Result)
*
* ```ts import.meta.vitest
* import { Cause, Result } from "effect"
*
* Cause.filterInterruptors(Cause.interrupt(1)) // => Result.succeed(new Set([1]))
* ```
*
* @see {@link interruptors} — always-succeeding variant
*
* @stability stable
* @category filtering
* @since 4.0.0
*/
const filterInterruptors = causeFilterInterruptors;
/**
* Formats a `Cause` as a human-readable string for logging or debugging.
*
* **When to use**
*
* Use to render a whole cause as one human-readable string for logs or
* diagnostics.
*
* **Details**
*
* Delegates to {@link prettyErrors} to convert each reason to an `Error`,
* then joins their stack traces with newlines. Nested `Error.cause` chains
* are rendered inline with indentation:
*
* ```text
* ErrorName: message
*     at ...
*     at ... {
*   [cause]: NestedError: message
*       at ...
* }
* ```
*
* Span annotations are appended to the relevant stack frames when available.
*
* **Gotchas**
*
* Rendering an empty cause produces an empty string because there are no
* errors to render.
*
* **Example** (Rendering a cause)
*
* ```ts import.meta.vitest
* import { Cause } from "effect"
*
* Cause.pretty(Cause.fail("something went wrong")).includes("something went wrong") // => true
* ```
*
* @see {@link prettyErrors} — get the individual `Error` instances
*
* @stability stable
* @category formatting
* @since 2.0.0
*/
const pretty = causePretty;
/**
* Checks whether an arbitrary value is a `Done` signal.
*
* **Example** (Checking the runtime type)
*
* ```ts import.meta.vitest
* import { Cause } from "effect"
*
* Cause.isDone(Cause.Done()) // => true
* Cause.isDone("not done") // => false
* ```
*
* @stability stable
* @category guards
* @since 4.0.0
*/
const isDone$1 = isDone$2;
/**
* Creates a `Done` signal with an optional value.
*
* **When to use**
*
* Use when you need to construct a low-level pull completion signal directly.
*
* @see {@link done} — create a failing `Effect` with `Done`
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Done = Done$1;
/**
* Creates an Effect that fails with a `Done` error. Shorthand for
* `Effect.fail(Cause.Done(value))`.
*
* **When to use**
*
* Use when you model stream or queue completion through the error channel.
*
* **Example** (Failing with Done)
*
* ```ts import.meta.vitest
* import { Cause, Effect, Exit } from "effect"
*
* const program = Cause.done("finished")
*
* await Effect.runPromiseExit(program) // => Exit.fail(Cause.Done("finished"))
* ```
*
* @see {@link Done} — create the signal value without an Effect
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const done$1 = done$2;
/**
* Constructs an `UnknownError`. The first argument is the original
* cause (stored in `Error.cause`); the second is an optional human-readable
* message.
*
* **Example** (Creating an UnknownError)
*
* ```ts import.meta.vitest
* import { Cause } from "effect"
*
* new Cause.UnknownError({ raw: true }, "Unexpected value").message // => "Unexpected value"
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const UnknownError = UnknownError$1;
/**
* Reads the annotations from a single `Reason` as a `Context`.
*
* **When to use**
*
* Use when you need tracing metadata (e.g. `StackTrace`) from
* a specific reason rather than the whole cause.
*
* **Example** (Reading reason annotations)
*
* ```ts import.meta.vitest
* import { Cause, Context } from "effect"
*
* class RequestId extends Context.Service<RequestId, string>()("RequestId") {}
*
* const reason = Cause.makeFailReason("error")
* const annotated = reason.annotate(Context.make(RequestId, "req-1"))
*
* Context.getOrUndefined(Cause.reasonAnnotations(annotated), RequestId) // => "req-1"
* ```
*
* @see {@link annotations} — merged annotations from all reasons in a cause
*
* @stability stable
* @category annotations
* @since 4.0.0
*/
const reasonAnnotations = reasonAnnotations$1;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Exit.js
/**
* Creates a successful Exit containing the given value.
*
* **When to use**
*
* Use when you need an Exit that contains a known success value.
*
* **Details**
*
* Returns a `Success<A>` with the provided value. Does not perform any
* computation.
*
* **Example** (Creating a successful Exit)
*
* ```ts import.meta.vitest
* import { Exit } from "effect"
*
* Exit.succeed(42) // => Exit.succeed(42)
* ```
*
* @see {@link fail} to create a failed Exit
* @see {@link void_ void} for a pre-allocated success with no value
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const succeed$4 = exitSucceed;
/**
* Creates a failed Exit from a Cause.
*
* **When to use**
*
* Use when you already have a `Cause<E>` and want to wrap it in an Exit
* for advanced error handling where you need full control over the Cause
* structure.
*
* **Details**
*
* Returns a `Failure<never, E>`. If you only have an error value, use
* {@link fail} instead.
*
* **Example** (Creating a failed Exit from a Cause)
*
* ```ts import.meta.vitest
* import { Cause, Exit } from "effect"
*
* Exit.failCause(Cause.fail("Something went wrong")) // => Exit.fail("Something went wrong")
* ```
*
* @see {@link fail} to create a Failure from a plain error value
* @see {@link die} to create a Failure from a defect
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const failCause$2 = exitFailCause;
/**
* Creates a failed Exit from a typed error value.
*
* **When to use**
*
* Use when you need to represent an expected typed failure as an `Exit`.
*
* **Details**
*
* The error is wrapped in a `Cause.Fail` internally.
*
* Returns a `Failure<never, E>`.
*
* **Example** (Creating a failed Exit)
*
* ```ts import.meta.vitest
* import { Exit } from "effect"
*
* Exit.fail("Something went wrong") // => Exit.fail("Something went wrong")
* ```
*
* @see {@link succeed} to create a successful Exit
* @see {@link die} to create a Failure from an unexpected defect
* @see {@link failCause} to create a Failure from a full Cause
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const fail$3 = exitFail;
const void_$1 = exitVoid;
/**
* Checks whether an Exit is a Success.
*
* **When to use**
*
* Use as a type guard to narrow `Exit<A, E>` to `Success<A, E>` and access the
* `value` property.
*
* **Example** (Narrowing to success)
*
* ```ts import.meta.vitest
* import { Exit } from "effect"
*
* const exit = Exit.succeed(42)
*
* if (Exit.isSuccess(exit)) {
*   exit.value // => 42
* }
* ```
*
* @see {@link isFailure} for the opposite check
* @see {@link match} for exhaustive pattern matching
*
* @stability stable
* @category guards
* @since 2.0.0
*/
const isSuccess = exitIsSuccess;
/**
* Checks whether an Exit is a Failure.
*
* **When to use**
*
* Use as a type guard to narrow `Exit<A, E>` to `Failure<A, E>` and access the
* `cause` property.
*
* **Example** (Narrowing to failure)
*
* ```ts import.meta.vitest
* import { Cause, Exit } from "effect"
*
* const exit = Exit.fail("error")
*
* if (Exit.isFailure(exit)) {
*   exit.cause // => Cause.fail("error")
* }
* ```
*
* @see {@link isSuccess} for the opposite check
* @see {@link match} for exhaustive pattern matching
*
* @stability stable
* @category guards
* @since 2.0.0
*/
const isFailure = exitIsFailure;
const DeferredProto = {
	["~effect/Deferred"]: {
		_A: identity,
		_E: identity
	},
	pipe() {
		return pipeArguments(this, arguments);
	}
};
const DeferredImpl = function() {
	this.resumes = void 0;
	this.effect = void 0;
};
DeferredImpl.prototype = DeferredProto;
/**
* Creates an empty `Deferred` synchronously outside the `Effect` runtime.
*
* **When to use**
*
* Use to allocate a `Deferred` synchronously when direct allocation outside
* `Effect` is required.
*
* **Example** (Creating a Deferred unsafely)
*
* ```ts import.meta.vitest
* import { Deferred } from "effect"
*
* const deferred = Deferred.makeUnsafe<number>()
* Deferred.isDoneUnsafe(deferred) // => false
* ```
*
* @stability stable
* @category unsafe
* @since 4.0.0
*/
const makeUnsafe$8 = () => new DeferredImpl();
/**
* Creates a new `Deferred`.
*
* **When to use**
*
* Use to allocate an empty `Deferred` inside an `Effect` workflow.
*
* **Example** (Creating a Deferred)
*
* ```ts import.meta.vitest
* import { Deferred, Effect } from "effect"
*
* const program = Effect.gen(function*() {
*   const deferred = yield* Deferred.make<number>()
*   yield* Deferred.succeed(deferred, 42)
*   return yield* Deferred.await(deferred)
* })
*
* await Effect.runPromise(program) // => 42
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const make$24 = () => sync$1(() => makeUnsafe$8());
const _await = (self) => callback$2((resume) => {
	if (self.effect) return resume(self.effect);
	self.resumes ??= [];
	self.resumes.push(resume);
	return sync$1(() => {
		const resumes = self.resumes;
		if (resumes === void 0) return;
		const index = resumes.indexOf(resume);
		if (index >= 0) resumes.splice(index, 1);
	});
});
/**
* Completes the `Deferred` with the specified `Exit` value, which will be
* propagated to all fibers waiting on the value of the `Deferred`.
*
* **When to use**
*
* Use to complete a `Deferred` from an already computed `Exit`.
*
* **Details**
*
* The returned effect succeeds with `true` when this call completed the
* `Deferred`, or `false` if it was already completed.
*
* **Example** (Completing a Deferred with an Exit)
*
* ```ts import.meta.vitest
* import { Deferred, Effect, Exit } from "effect"
*
* const program = Effect.gen(function*() {
*   const deferred = yield* Deferred.make<number>()
*   yield* Deferred.done(deferred, Exit.succeed(42))
*   return yield* Effect.exit(Deferred.await(deferred))
* })
*
* await Effect.runPromise(program) // => Exit.succeed(42)
* ```
*
* @see {@link complete} for completing from an effect and memoizing its result
* @see {@link completeWith} for storing an effect directly
* @see {@link succeed} for completing with a success value
* @see {@link failCause} for completing with a failure cause
*
* @stability stable
* @category completion
* @since 2.0.0
*/
const done = /* @__PURE__ */ dual(2, (self, effect) => sync$1(() => doneUnsafe(self, effect)));
/**
* Returns `true` if this `Deferred` has already been completed with a value or
* an error, `false` otherwise.
*
* **When to use**
*
* Use to check completion status inside an `Effect` workflow.
*
* **Example** (Checking Deferred completion)
*
* ```ts import.meta.vitest
* import { Deferred, Effect } from "effect"
*
* const program = Effect.gen(function*() {
*   const deferred = yield* Deferred.make<number>()
*   const beforeCompletion = yield* Deferred.isDone(deferred)
*   yield* Deferred.succeed(deferred, 42)
*   const afterCompletion = yield* Deferred.isDone(deferred)
*   return [beforeCompletion, afterCompletion]
* })
*
* await Effect.runPromise(program) // => [false, true]
* ```
*
* @stability stable
* @category predicates
* @since 2.0.0
*/
const isDone = (self) => sync$1(() => isDoneUnsafe(self));
/**
* Returns whether this `Deferred` has already been completed synchronously.
*
* **When to use**
*
* Use to check `Deferred` completion synchronously in code that cannot return
* an `Effect`, such as low-level integration code.
*
* @see {@link isDone} for checking completion inside `Effect`
* @see {@link poll} for reading the completed effect when available
*
* @stability stable
* @category predicates
* @since 4.0.0
*/
const isDoneUnsafe = (self) => self.effect !== void 0;
/**
* Attempts to complete the `Deferred` with the specified value.
*
* **When to use**
*
* Use to complete a `Deferred` with a successful value.
*
* **Details**
*
* Fibers waiting on the `Deferred` receive the value only if this call
* completes it. The returned effect succeeds with `true` when this call
* completed the `Deferred`, or `false` if it was already completed.
*
* **Example** (Completing a Deferred with a value)
*
* ```ts import.meta.vitest
* import { Deferred, Effect } from "effect"
*
* const program = Effect.gen(function*() {
*   const deferred = yield* Deferred.make<number>()
*   yield* Deferred.succeed(deferred, 42)
*
*   return yield* Deferred.await(deferred)
* })
*
* await Effect.runPromise(program) // => 42
* ```
*
* @stability stable
* @category completion
* @since 2.0.0
*/
const succeed$3 = /*#__PURE__*/ dual(2, (self, value) => done(self, exitSucceed(value)));
/**
* Attempts to complete the `Deferred` synchronously with the specified
* completion effect.
*
* **When to use**
*
* Use to complete a `Deferred` synchronously in low-level code that already has
* the completion effect.
*
* **Details**
*
* This mutates the `Deferred` directly and should be reserved for low-level
* code; prefer the effectful completion APIs when possible. Returns `true` if
* this call completed the `Deferred`, or `false` if it was already completed.
*
* **Example** (Completing a Deferred unsafely)
*
* ```ts import.meta.vitest
* import { Deferred, Effect } from "effect"
*
* const deferred = Deferred.makeUnsafe<number>()
* Deferred.doneUnsafe(deferred, Effect.succeed(42)) // => true
* ```
*
* @stability stable
* @category unsafe
* @since 4.0.0
*/
const doneUnsafe = (self, effect) => {
	if (self.effect) return false;
	self.effect = effect;
	if (self.resumes) {
		const resumes = self.resumes;
		self.resumes = void 0;
		for (let i = 0; i < resumes.length; i++) resumes[i](effect);
	}
	return true;
};
/**
* Runs an `Effect` and attempts to complete a `Deferred` with the effect's
* result.
*
* **When to use**
*
* Use to pipe an effect result into a `Deferred` while preserving success,
* failure, defects, and interruption.
*
* **Details**
*
* If the effect succeeds, fails, dies, or is interrupted, that result is used
* as the attempted completion. The returned effect cannot fail; it succeeds
* with `true` if it completed the `Deferred`, or `false` if the `Deferred` was
* already completed.
*
* **Example** (Completing a Deferred from an effect result)
*
* ```ts import.meta.vitest
* import { Deferred, Effect } from "effect"
*
* const successEffect = Effect.succeed(42)
*
* const program = Effect.gen(function*() {
*   const deferred = yield* Deferred.make<number, string>()
*   const isCompleted = yield* Deferred.into(successEffect, deferred)
*   const value = yield* Deferred.await(deferred)
*   return [isCompleted, value]
* })
*
* await Effect.runPromise(program) // => [true, 42]
* ```
*
* @stability stable
* @category completion
* @since 4.0.0
*/
const into = /*#__PURE__*/ dual(2, (self, deferred) => uninterruptibleMask$1((restore) => flatMap$2(exit$1(restore(self)), (exit) => done(deferred, exit))));
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Scope.js
/**
* Controls how long resources stay open.
*
* A scope is a lifetime boundary. Code can register cleanup effects on it, and
* closing the scope runs those cleanups with the `Exit` value that ended the
* work. Most application code uses higher-level APIs such as `Effect.scoped`
* and `Layer`, while this module is useful when code needs to create, provide,
* fork, close, or inspect scopes directly.
*
* @stability stable
* @since 2.0.0
*/
/**
* Creates a new `Scope` synchronously without wrapping it in an `Effect`.
* This is useful when you need a scope immediately but should be used with caution
* as it doesn't provide the same safety guarantees as the `Effect`-wrapped version.
*
* **When to use**
*
* Use when a scope must be allocated synchronously and the caller will close it
* manually.
*
* **Example** (Creating a scope synchronously)
*
* ```ts import.meta.vitest
* import { Effect, Exit, Scope } from "effect"
*
* const scope = Scope.makeUnsafe("sequential")
* const cleanups: Array<string> = []
* const program = Effect.gen(function*() {
*   yield* Scope.addFinalizer(scope, Effect.sync(() => cleanups.push("Cleanup")))
*   yield* Scope.close(scope, Exit.void)
* })
*
* Effect.runSync(program)
* cleanups // => ["Cleanup"]
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const makeUnsafe$7 = scopeMakeUnsafe;
/**
* Provides a concrete `Scope` to an effect.
*
* **When to use**
*
* Use to run an effect that requires `Scope` with a scope managed by the
* caller.
*
* **Details**
*
* Providing the scope removes the `Scope` requirement from the effect context.
*
* **Example** (Providing a scope)
*
* ```ts import.meta.vitest
* import { Effect, Exit, Scope } from "effect"
*
* const events: Array<string> = []
* const program = Effect.gen(function*() {
*   const scope = yield* Scope.Scope
*   yield* Scope.addFinalizer(scope, Effect.sync(() => events.push("cleanup")))
*   events.push("working")
* })
*
* const withScope = Effect.gen(function*() {
*   const scope = yield* Scope.make()
*   yield* Scope.provide(scope)(program)
*   yield* Scope.close(scope, Exit.void)
* })
*
* Effect.runSync(withScope)
* events // => ["working", "cleanup"]
* ```
*
* @stability stable
* @category combinators
* @since 4.0.0
*/
const provide$4 = provideScope;
/**
* Registers a finalizer effect on a scope.
*
* **Details**
*
* If the scope is open, the finalizer runs when the scope closes, regardless of
* whether the scope closes successfully or with an error. If the scope is
* already closed, the finalizer runs immediately.
*
* **Example** (Adding finalizers)
*
* ```ts import.meta.vitest
* import { Effect, Exit, Scope } from "effect"
*
* const events: Array<string> = []
* const program = Effect.gen(function*() {
*   const scope = yield* Scope.make()
*   yield* Scope.addFinalizer(scope, Effect.sync(() => events.push("cleanup 1")))
*   yield* Scope.addFinalizer(scope, Effect.sync(() => events.push("cleanup 2")))
*   yield* Scope.addFinalizer(scope, Effect.sync(() => events.push("cleanup 3")))
*   events.push("work")
*   yield* Scope.close(scope, Exit.void)
* })
*
* Effect.runSync(program)
* events // => ["work", "cleanup 3", "cleanup 2", "cleanup 1"]
* ```
*
* @stability stable
* @category combinators
* @since 2.0.0
*/
const addFinalizer$1 = scopeAddFinalizer;
/**
* Creates a closeable child scope registered with a parent scope.
*
* **Details**
*
* Closing the parent closes the child with the same exit value, and closing the
* child detaches it from the parent. The optional finalizer strategy configures
* the child scope and defaults to `"sequential"` when omitted.
*
* **Example** (Creating a child scope)
*
* ```ts import.meta.vitest
* import { Effect, Exit, Scope } from "effect"
*
* const cleanups: Array<string> = []
* const nestedScopes = Effect.gen(function*() {
*   const parentScope = yield* Scope.make("sequential")
*   yield* Scope.addFinalizer(parentScope, Effect.sync(() => cleanups.push("parent")))
*   const childScope = yield* Scope.fork(parentScope, "parallel")
*   yield* Scope.addFinalizer(childScope, Effect.sync(() => cleanups.push("child")))
*   yield* Scope.close(childScope, Exit.void)
*   yield* Scope.close(parentScope, Exit.void)
* })
*
* Effect.runSync(nestedScopes)
* cleanups // => ["child", "parent"]
* ```
*
* @stability stable
* @category combinators
* @since 2.0.0
*/
const fork = scopeFork;
/**
* Creates a closeable child scope synchronously and registers it with a parent scope.
*
* **When to use**
*
* Use when a child scope must be created synchronously and the caller controls
* both parent and child scope lifetimes.
*
* **Details**
*
* Closing the parent closes the child with the same exit value, and closing the
* child detaches it from the parent. The optional finalizer strategy configures
* the child scope and defaults to `"sequential"` when omitted.
*
* **Example** (Creating a child scope synchronously)
*
* ```ts import.meta.vitest
* import { Effect, Exit, Scope } from "effect"
*
* const cleanups: Array<string> = []
* const program = Effect.gen(function*() {
*   const parentScope = Scope.makeUnsafe("sequential")
*   const childScope = Scope.forkUnsafe(parentScope, "parallel")
*   yield* Scope.addFinalizer(parentScope, Effect.sync(() => cleanups.push("parent")))
*   yield* Scope.addFinalizer(childScope, Effect.sync(() => cleanups.push("child")))
*   yield* Scope.close(childScope, Exit.void)
*   yield* Scope.close(parentScope, Exit.void)
* })
*
* Effect.runSync(program)
* cleanups // => ["child", "parent"]
* ```
*
* @stability stable
* @category combinators
* @since 4.0.0
*/
const forkUnsafe = scopeForkUnsafe;
/**
* Closes a scope and runs its registered finalizers.
*
* **When to use**
*
* Use to close a scope manually with a specific exit value.
*
* **Details**
*
* Finalizers run in the scope's configured order and receive the supplied
* `Exit`.
* By default, finalizers run uninterruptibly, so interrupting the closing fiber
* waits for them to finish; a finalizer can explicitly restore interruptibility.
*
* **Example** (Running scope finalizers)
*
* ```ts import.meta.vitest
* import { Effect, Exit, Scope } from "effect"
*
* const events: Array<string> = []
* const resourceManagement = Effect.gen(function*() {
*   const scope = yield* Scope.make("sequential")
*   yield* Scope.addFinalizer(scope, Effect.sync(() => events.push("database")))
*   yield* Scope.addFinalizer(scope, Effect.sync(() => events.push("file")))
*   yield* Scope.addFinalizer(scope, Effect.sync(() => events.push("memory")))
*   events.push("work")
*   yield* Scope.close(scope, Exit.succeed("Success!"))
* })
*
* Effect.runSync(resourceManagement)
* events // => ["work", "memory", "file", "database"]
* ```
*
* @stability stable
* @category combinators
* @since 2.0.0
*/
const close = scopeClose;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Layer.js
const TypeId$27 = "~effect/Layer";
const MemoMapTypeId = "~effect/Layer/MemoMap";
const makeMemoMapEntry = (memoMap, layer) => {
	const entry = {
		observers: 0,
		deferred: makeUnsafe$8(),
		scope: makeUnsafe$7(),
		finalizer: (exit) => suspend$3(() => {
			if (--entry.observers > 0) return void_$2;
			memoMap.map.delete(layer);
			return close(entry.scope, exit);
		})
	};
	return entry;
};
const memoMapObserve = (entry, scope) => {
	if (scope.state._tag === "Closed") return false;
	entry.observers++;
	scopeAddFinalizerUnsafe(scope, {}, entry.finalizer);
	return true;
};
const LayerProto = {
	[TypeId$27]: {
		_ROut: identity,
		_E: identity,
		_RIn: identity
	},
	pipe() {
		return pipeArguments(this, arguments);
	}
};
const fromBuildUnsafe = (build) => {
	const self = Object.create(LayerProto);
	self.build = build;
	return self;
};
/**
* Constructs a `Layer` from a function that uses a `MemoMap` and `Scope` to
* build the layer.
*
* **Details**
*
* The function receives a `MemoMap` for memoization and a `Scope` for resource management.
* A child scope is created, and if the build fails, the child scope is closed.
*
* **Example** (Constructing a layer from a build function)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer } from "effect"
*
* class Database extends Context.Service<Database, {
*   readonly query: (sql: string) => Effect.Effect<string>
* }>()("Database") {}
*
* const databaseLayer = Layer.fromBuild(() =>
*   Effect.sync(() =>
*     Context.make(Database, {
*       query: (sql: string) => Effect.succeed("result")
*     })
*   )
* )
*
* const program = Database.use((database) => database.query("SELECT 1"))
* Effect.runSync(Effect.provide(program, databaseLayer)) // => "result"
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const fromBuild = (build) => fromBuildUnsafe((memoMap, scope) => {
	const layerScope = forkUnsafe(scope);
	return onExit$1(build(memoMap, layerScope), (exit) => exit._tag === "Failure" ? close(layerScope, exit) : void_$2);
});
/**
* Constructs a `Layer` from a function that uses a `MemoMap` and `Scope` to
* build the layer, with automatic memoization.
*
* **Details**
*
* This is similar to `fromBuild` but provides automatic memoization of the layer construction.
* The layer will be memoized based on the provided `MemoMap`.
*
* **Example** (Memoizing layer construction)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer } from "effect"
*
* class Database extends Context.Service<Database, {
*   readonly query: (sql: string) => Effect.Effect<string>
* }>()("Database") {}
*
* const databaseLayer = Layer.fromBuildMemo(() =>
*   Effect.sync(() =>
*     Context.make(Database, {
*       query: (sql: string) => Effect.succeed("result")
*     })
*   )
* )
*
* const program = Database.use((database) => database.query("SELECT 1"))
* Effect.runSync(Effect.provide(program, databaseLayer)) // => "result"
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const fromBuildMemo = (build) => {
	const self = fromBuild((memoMap, scope) => memoMap.getOrElseMemoize(self, scope, build));
	return self;
};
var MemoMapImpl = class {
	get [MemoMapTypeId]() {
		return MemoMapTypeId;
	}
	parent;
	constructor(parent) {
		this.parent = parent;
	}
	map = /*#__PURE__*/ new Map();
	get(layer, scope) {
		const local = this.map.get(layer);
		if (local) {
			memoMapObserve(local, scope);
			return local.deferred.effect ?? _await(local.deferred);
		}
		return this.parent?.get(layer, scope);
	}
	getOrElseMemoize(layer, scope, build) {
		return suspend$3(() => {
			let deferred;
			return onExitPrimitive$1(suspend$3(() => {
				const existing = this.get(layer, scope);
				if (existing) return existing;
				const entry = makeMemoMapEntry(this, layer);
				if (!memoMapObserve(entry, scope)) return build(this, scope);
				deferred = entry.deferred;
				this.map.set(layer, entry);
				return build(this, entry.scope);
			}), (exit) => {
				if (deferred) doneUnsafe(deferred, exit);
			});
		});
	}
};
/**
* Constructs a `MemoMap` synchronously so it can be used to build additional layers.
*
* **Example** (Creating a memo map unsafely)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer } from "effect"
*
* class Database extends Context.Service<Database, {
*   readonly query: (sql: string) => Effect.Effect<string>
* }>()("Database") {}
*
* // Create a memo map for manual layer building
* const program = Effect.gen(function*() {
*   const memoMap = Layer.makeMemoMapUnsafe()
*   const scope = yield* Effect.scope
*
*   const dbLayer = Layer.succeed(Database, {
*     query: Effect.fn("Database.query")((sql: string) => Effect.succeed("result"))
*   })
*   const context = yield* Layer.buildWithMemoMap(dbLayer, memoMap, scope)
*
*   return Context.get(context, Database)
* })
*
* const database = Effect.runSync(Effect.scoped(program))
* Effect.runSync(database.query("SELECT 1")) // => "result"
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const makeMemoMapUnsafe = () => new MemoMapImpl();
/**
* Constructs a child `MemoMap` synchronously, allowing it to reuse layers
* already memoized in the parent while isolating any new layer allocations to
* the child map.
*
* **When to use**
*
* Use to synchronously fork a memo map for manual layer building when child
* builds should see parent memoized layers without writing newly built layers
* back to the parent.
*
* @see {@link forkMemoMap} for allocating the child memo map inside `Effect`
* @see {@link makeMemoMapUnsafe} for creating a root memo map without a parent
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const forkMemoMapUnsafe = (parent) => new MemoMapImpl(parent);
/**
* Context service for the current `MemoMap` used in layer construction.
*
* **When to use**
*
* Use when building custom layer operations that need to access the current
* memoization map from the fiber context.
*
* **Details**
*
* This service wraps a `MemoMap` as a `Context.Service`, making it available
* for dependency injection during layer construction.
*
* @see {@link MemoMap} the memoization map type wrapped by this service
*
* @stability stable
* @category services
* @since 3.13.0
*/
var CurrentMemoMap = class CurrentMemoMap extends (/*#__PURE__*/ Service()("effect/Layer/CurrentMemoMap")) {
	static forkOrCreate(self) {
		const current = getOrUndefined(self, CurrentMemoMap);
		return current ? forkMemoMapUnsafe(current) : makeMemoMapUnsafe();
	}
};
/**
* Builds a layer into an `Effect` value, using the specified `MemoMap` to memoize
* the layer construction.
*
* **Example** (Building layers with an explicit memo map)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer } from "effect"
*
* class Database extends Context.Service<Database, {
*   readonly query: (sql: string) => Effect.Effect<string>
* }>()("Database") {}
*
* class Logger extends Context.Service<Logger, {
*   readonly log: (msg: string) => Effect.Effect<void>
* }>()("Logger") {}
*
* const logs: Array<string> = []
*
* // Build layers with explicit memoization control
* const program = Effect.gen(function*() {
*   const memoMap = yield* Layer.makeMemoMap
*   const scope = yield* Effect.scope
*
*   // Build database layer with memoization
*   const dbLayer = Layer.succeed(Database, {
*     query: Effect.fn("Database.query")((sql: string) => Effect.succeed("result"))
*   })
*   const dbContext = yield* Layer.buildWithMemoMap(dbLayer, memoMap, scope)
*
*   // Build logger layer with same memoization (reuses memo if same layer)
*   const loggerLayer = Layer.succeed(Logger, {
*     log: Effect.fn("Logger.log")((msg: string) => Effect.sync(() => logs.push(msg)))
*   })
*   const loggerContext = yield* Layer.buildWithMemoMap(
*     loggerLayer,
*     memoMap,
*     scope
*   )
*
*   return {
*     database: Context.get(dbContext, Database),
*     logger: Context.get(loggerContext, Logger)
*   }
* })
*
* const services = Effect.runSync(Effect.scoped(program))
* Effect.runSync(services.logger.log("ready"))
* logs // => ["ready"]
* ```
*
* @stability stable
* @category destructors
* @since 2.0.0
*/
const buildWithMemoMap = /*#__PURE__*/ dual(3, (self, memoMap, scope) => provideService$1(map$5(suspend$3(() => self.build(memoMap, scope)), add(CurrentMemoMap, memoMap)), CurrentMemoMap, memoMap));
/**
* Builds a layer using an explicit scope.
*
* **When to use**
*
* Use to control the lifetime of layer resources with a scope supplied by the
* caller.
*
* **Details**
*
* Resources created by the layer are released when the supplied scope is
* closed, unless a resource extends its own scope.
*
* **Example** (Building a layer with an explicit scope)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer, Scope } from "effect"
*
* class Database extends Context.Service<Database, {
*   readonly query: (sql: string) => Effect.Effect<string>
* }>()("Database") {}
*
* const logs: Array<string> = []
*
* // Build a layer with explicit scope control
* const program = Effect.gen(function*() {
*   const scope = yield* Effect.scope
*
*   const dbLayer = Layer.effect(Database, Effect.gen(function*() {
*     logs.push("Initializing database...")
*     yield* Scope.addFinalizer(
*       scope,
*       Effect.sync(() => logs.push("Database closed"))
*     )
*     return { query: Effect.fn("Database.query")((sql: string) => Effect.succeed(`Result: ${sql}`)) }
*   }))
*
*   // Build with specific scope - resources tied to this scope
*   const context = yield* Layer.buildWithScope(dbLayer, scope)
*   const database = Context.get(context, Database)
*
*   return yield* database.query("SELECT * FROM users")
*   // Database will be closed when scope is closed
* })
*
* Effect.runSync(Effect.scoped(program)) // => "Result: SELECT * FROM users"
* logs // => ["Initializing database...", "Database closed"]
* ```
*
* @stability stable
* @category destructors
* @since 2.0.0
*/
const buildWithScope = /*#__PURE__*/ dual(2, (self, scope) => withFiber$1((fiber) => buildWithMemoMap(self, CurrentMemoMap.forkOrCreate(fiber.context), scope)));
/**
* Constructs a layer that provides a single service from an already available
* value.
*
* **When to use**
*
* Use when you need a `Layer` that provides a service from an already
* constructed implementation without effectful acquisition.
*
* **Example** (Creating a layer from a service implementation)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer } from "effect"
*
* class Database extends Context.Service<Database, {
*   readonly query: (sql: string) => Effect.Effect<string>
* }>()("Database") {}
*
* const DatabaseLayer = Layer.succeed(Database, {
*   query: Effect.fn("Database.query")((sql: string) => Effect.succeed(`Query result: ${sql}`))
* })
* const program = Database.use((database) => database.query("SELECT 1"))
* Effect.runSync(Effect.provide(program, DatabaseLayer)) // => "Query result: SELECT 1"
* ```
*
* @see {@link sync} for constructing layers from lazy values
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const succeed$2 = function() {
	if (arguments.length === 1) return (resource) => succeedContext(make$27(arguments[0], resource));
	return succeedContext(make$27(arguments[0], arguments[1]));
};
/**
* Constructs a layer that provides all services in an already available
* `Context`.
*
* **When to use**
*
* Use when you need a `Layer` built from an existing `Context`, including when
* you need to provide multiple services at once.
*
* **Details**
*
* This is a more general version of `succeed` that allows you to provide
* multiple services at once through a `Context`.
*
* **Example** (Providing multiple services from a context)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer } from "effect"
*
* class Database extends Context.Service<Database, {
*   readonly query: (sql: string) => Effect.Effect<string>
* }>()("Database") {}
*
* class Logger extends Context.Service<Logger, {
*   readonly log: (msg: string) => Effect.Effect<void>
* }>()("Logger") {}
*
* const logs: Array<string> = []
* const context = Context.make(Database, {
*   query: Effect.fn("Database.query")((sql: string) => Effect.succeed("result"))
* }).pipe(
*   Context.add(Logger, {
*     log: (msg: string) => Effect.sync(() => logs.push(msg))
*   })
* )
*
* const layer = Layer.succeedContext(context)
* const program = Logger.use((logger) => logger.log("ready"))
* Effect.runSync(Effect.provide(program, layer))
* logs // => ["ready"]
* ```
*
* @see {@link succeed} for providing a single service from a value
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const succeedContext = (context) => fromBuildUnsafe(constant(succeed$5(context)));
/**
* An empty layer that provides no services, cannot fail, has no requirements,
* and performs no construction or finalization work.
*
* **When to use**
*
* Use as the no-op branch when conditionally composing layers.
*
* **Example** (Disabling optional lifecycle work)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer, Option } from "effect"
*
* const Service = Context.Service<string>("Service")
* const context = Effect.runSync(Effect.scoped(Layer.build(Layer.empty)))
* Context.getOption(context, Service) // => Option.none()
* ```
*
* @see {@link effectDiscard} for running an effect while providing no services
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const empty$5 = /*#__PURE__*/ succeedContext(/*#__PURE__*/ empty$8());
/**
* Constructs a layer from an effect that produces a single service.
*
* **When to use**
*
* Use when you need to construct a `Layer`-provided service with an `Effect`,
* dependencies, or scoped resource acquisition.
*
* **Details**
*
* This allows you to create a `Layer` from an `Effect` that produces a service.
* The `Effect` is executed in the scope of the layer, allowing for proper
* resource management.
*
* **Example** (Creating a layer from an effect)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer } from "effect"
*
* class Database extends Context.Service<Database, {
*   readonly query: (sql: string) => Effect.Effect<string>
* }>()("Database") {}
*
* const layer = Layer.effect(Database,
*   Effect.sync(() => ({
*     query: (sql: string) => Effect.succeed(`Query: ${sql}`)
*   }))
* )
* const program = Database.use((database) => database.query("SELECT 1"))
* Effect.runSync(Effect.provide(program, layer)) // => "Query: SELECT 1"
* ```
*
* @see {@link effectContext} for effectfully providing multiple services
* @see {@link effectDiscard} for running construction work without providing services
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const effect = function() {
	if (arguments.length === 1) return (effect) => effectImpl(arguments[0], effect);
	return effectImpl(arguments[0], arguments[1]);
};
const effectImpl = (service, effect) => effectContext(map$5(effect, (value) => make$27(service, value)));
/**
* Constructs a layer from an effect that produces all services in a `Context`.
*
* **When to use**
*
* Use when you need a `Layer` that effectfully constructs a `Context` with
* multiple services.
*
* **Details**
*
* This allows you to create a `Layer` from an effectful computation that
* returns multiple services. The `Effect` is executed in the scope of the
* layer.
*
* **Example** (Creating a layer from an effectful context)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer } from "effect"
*
* class Database extends Context.Service<
*   Database,
*   { readonly query: (sql: string) => Effect.Effect<string> }
* >()("Database") {}
*
* const layer = Layer.effectContext(
*   Effect.succeed(Context.make(Database, {
*     query: (sql: string) => Effect.succeed(`Query: ${sql}`)
*   }))
* )
* const program = Database.use((database) => database.query("SELECT 1"))
* Effect.runSync(Effect.provide(program, layer)) // => "Query: SELECT 1"
* ```
*
* @see {@link effect} for effectfully providing a single service
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const effectContext = (effect) => fromBuildMemo((_, scope) => provide$4(effect, scope));
/**
* Constructs a layer from an effect, discarding its value and providing no
* services.
*
* **When to use**
*
* Use when layer construction should run an Effect for its side effects while providing no
* services.
*
* **Example** (Running an effect during layer construction)
*
* ```ts import.meta.vitest
* import { Effect, Layer } from "effect"
*
* const logs: Array<string> = []
* const initLayer = Layer.effectDiscard(
*   Effect.sync(() => {
*     logs.push("Initializing application...")
*   })
* )
* Effect.runSync(Effect.scoped(Layer.build(initLayer)))
* logs // => ["Initializing application..."]
* ```
*
* @see {@link empty} for a no-op layer that performs no construction work
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const effectDiscard = (effect) => effectContext(as$1(effect, empty$8()));
const unwrapKey = /*#__PURE__*/ Service("effect/Layer/unwrap");
/**
* Unwraps a `Layer` from an `Effect`, flattening the nested structure.
*
* **When to use**
*
* Use when you have an `Effect` that produces a `Layer` and you want to
* use that layer directly.
*
* **Details**
*
* The resulting Layer will have the combined error and dependency types from
* both the outer Effect and the inner Layer.
*
* **Example** (Unwrapping an effectful layer)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer } from "effect"
*
* class Database extends Context.Service<Database, {
*   readonly query: (sql: string) => Effect.Effect<string>
* }>()("Database") {}
*
* const layerEffect = Effect.succeed(
*   Layer.succeed(Database, { query: Effect.fn("Database.query")((sql: string) => Effect.succeed("result")) })
* )
*
* const unwrappedLayer = Layer.unwrap(layerEffect)
* const program = Database.use((database) => database.query("SELECT 1"))
* Effect.runSync(Effect.provide(program, unwrappedLayer)) // => "result"
* ```
*
* @stability stable
* @category converting
* @since 4.0.0
*/
const unwrap$3 = (self) => flatMap$1(effect(unwrapKey)(self), get$4(unwrapKey));
const mergeAllEffect = (layers, memoMap, scope) => {
	const parentScope = forkUnsafe(scope, "parallel");
	return forEach$2(layers, (layer) => layer.build(memoMap, forkUnsafe(parentScope, "sequential")), { concurrency: layers.length }).pipe(map$5((context) => mergeAll$1(...context)));
};
/**
* Combines all the provided layers concurrently, creating a new layer with
* merged input, error, and output types.
*
* **When to use**
*
* Use when you need to combine multiple independent layers.
*
* **Details**
*
* All layers are built concurrently, and their outputs are merged into a single layer.
*
* If multiple merged layers depend on the same layer value, that dependency is
* shared by default. Reuse a named layer value when you want services to share
* the same resource, such as one database pool.
*
* **Example** (Merging independent layers)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer } from "effect"
*
* class Database extends Context.Service<Database, {
*   readonly query: (sql: string) => Effect.Effect<string>
* }>()("Database") {}
*
* class Logger extends Context.Service<Logger, {
*   readonly log: (msg: string) => Effect.Effect<void>
* }>()("Logger") {}
*
* const dbLayer = Layer.succeed(Database, {
*   query: Effect.fn("Database.query")((sql: string) => Effect.succeed("result"))
* })
* const logs: Array<string> = []
* const loggerLayer = Layer.succeed(Logger, {
*   log: Effect.fn("Logger.log")((msg: string) => Effect.sync(() => logs.push(msg)))
* })
*
* const mergedLayer = Layer.mergeAll(dbLayer, loggerLayer)
* const program = Logger.use((logger) => logger.log("ready"))
* Effect.runSync(Effect.provide(program, mergedLayer))
* logs // => ["ready"]
* ```
*
* @see {@link merge} for merging one layer with another layer or array
*
* @stability stable
* @category zipping
* @since 2.0.0
*/
const mergeAll = (...layers) => fromBuild((memoMap, scope) => mergeAllEffect(layers, memoMap, scope));
/**
* Merges this layer with another layer concurrently, producing a new layer with
* combined input, error, and output types.
*
* **When to use**
*
* Use to combine an existing `Layer` with another `Layer` or an array of
* layers while preserving pipeline style.
*
* **Details**
*
* This is a binary version of `mergeAll` that merges exactly two layers or one
* layer with an array of layers. The layers are built concurrently and their
* outputs are combined.
*
* **Example** (Merging two layers)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer } from "effect"
*
* class Database extends Context.Service<Database, {
*   readonly query: (sql: string) => Effect.Effect<string>
* }>()("Database") {}
*
* class Logger extends Context.Service<Logger, {
*   readonly log: (msg: string) => Effect.Effect<void>
* }>()("Logger") {}
*
* const dbLayer = Layer.succeed(Database, {
*   query: Effect.fn("Database.query")((sql: string) => Effect.succeed("result"))
* })
* const loggerLayer = Layer.succeed(Logger, {
*   log: Effect.fn("Logger.log")((_msg: string) => Effect.void)
* })
*
* const mergedLayer = Layer.merge(dbLayer, loggerLayer)
* const program = Database.use((database) => database.query("SELECT 1"))
* Effect.runSync(Effect.provide(program, mergedLayer)) // => "result"
* ```
*
* @see {@link mergeAll} for merging several layers at once
*
* @stability stable
* @category zipping
* @since 2.0.0
*/
const merge$2 = /*#__PURE__*/ dual(2, (self, that) => mergeAll(self, ...Array.isArray(that) ? that : [that]));
const provideWith = (self, that, f) => fromBuild((memoMap, scope) => flatMap$2(Array.isArray(that) ? mergeAllEffect(that, memoMap, scope) : that.build(memoMap, scope), (context) => self.build(memoMap, scope).pipe(provideContext$1(context), map$5((merged) => f(merged, context)))));
/**
* Feeds the output services of the dependency layer into the requirements of
* this layer, returning a layer that only provides the services from this layer.
*
* **When to use**
*
* Use when you need to hide an implementation dependency layer from callers.
*
* **Details**
*
* In `serviceLayer.pipe(Layer.provide(dependencyLayer))`, the dependency layer is
* built first and is used to satisfy the requirements of `serviceLayer`.
*
* **Example** (Providing layer dependencies)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer } from "effect"
*
* class Database extends Context.Service<Database, {
*   readonly query: (sql: string) => Effect.Effect<string>
* }>()("Database") {}
*
* class UserService extends Context.Service<UserService, {
*   readonly getUser: (id: string) => Effect.Effect<{
*     id: string
*     name: string
*   }>
* }>()("UserService") {}
*
* class Logger extends Context.Service<Logger, {
*   readonly log: (msg: string) => Effect.Effect<void>
* }>()("Logger") {}
*
* // Create dependency layers
* const databaseLayer = Layer.succeed(Database, {
*   query: Effect.fn("Database.query")((sql: string) => Effect.succeed(`DB: ${sql}`))
* })
*
* const logs: Array<string> = []
* const loggerLayer = Layer.succeed(Logger, {
*   log: Effect.fn("Logger.log")((msg: string) => Effect.sync(() => logs.push(`[LOG] ${msg}`)))
* })
*
* // UserService depends on Database and Logger
* const userServiceLayer = Layer.effect(UserService, Effect.gen(function*() {
*   const database = yield* Database
*   const logger = yield* Logger
*
*   return {
*     getUser: Effect.fn("UserService.getUser")(function*(id: string) {
*         yield* logger.log(`Looking up user ${id}`)
*         const result = yield* database.query(
*           `SELECT * FROM users WHERE id = ${id}`
*         )
*         return { id, name: result }
*       })
*   }
* }))
*
* // Provide dependencies to UserService layer
* const userServiceWithDependencies = userServiceLayer.pipe(
*   Layer.provide(Layer.mergeAll(databaseLayer, loggerLayer))
* )
*
* // Now UserService layer has no dependencies
* const program = Effect.gen(function*() {
*   const userService = yield* UserService
*   return yield* userService.getUser("123")
* }).pipe(
*   Effect.provide(userServiceWithDependencies)
* )
* Effect.runSync(program) // => { id: "123", name: "DB: SELECT * FROM users WHERE id = 123" }
* logs // => ["[LOG] Looking up user 123"]
* ```
*
* @see {@link provideMerge} for retaining the dependency services
*
* @stability stable
* @category providing services
* @since 2.0.0
*/
const provide$3 = /*#__PURE__*/ dual(2, (self, that) => provideWith(self, that, identity));
/**
* Feeds the output services of the dependency layer into the requirements of
* this layer, returning a layer that provides both sets of services.
*
* **When to use**
*
* Use when you need to compose `Layer`s while keeping both the constructed
* service and the dependency used to build it available.
*
* **Details**
*
* Prefer {@link provide} when the dependency should stay private.
*
* **Example** (Providing dependencies while retaining services)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer } from "effect"
*
* class Database extends Context.Service<Database, {
*   readonly query: (sql: string) => Effect.Effect<string>
* }>()("Database") {}
*
* class Logger extends Context.Service<Logger, {
*   readonly log: (msg: string) => Effect.Effect<void>
* }>()("Logger") {}
*
* class UserService extends Context.Service<UserService, {
*   readonly getUser: (id: string) => Effect.Effect<{
*     id: string
*     name: string
*   }>
* }>()("UserService") {}
*
* // Create dependency layers
* const databaseLayer = Layer.succeed(Database, {
*   query: Effect.fn("Database.query")((sql: string) => Effect.succeed(`DB: ${sql}`))
* })
*
* const logs: Array<string> = []
* const loggerLayer = Layer.succeed(Logger, {
*   log: Effect.fn("Logger.log")((msg: string) => Effect.sync(() => logs.push(`[LOG] ${msg}`)))
* })
*
* // UserService depends on Database and Logger
* const userServiceLayer = Layer.effect(UserService, Effect.gen(function*() {
*   const database = yield* Database
*   const logger = yield* Logger
*
*   return {
*     getUser: Effect.fn("UserService.getUser")(function*(id: string) {
*         yield* logger.log(`Looking up user ${id}`)
*         const result = yield* database.query(
*           `SELECT * FROM users WHERE id = ${id}`
*         )
*         return { id, name: result }
*       })
*   }
* }))
*
* // Provide dependencies and merge all services together
* const allServicesLayer = userServiceLayer.pipe(
*   Layer.provideMerge(Layer.mergeAll(databaseLayer, loggerLayer))
* )
*
* // Now the resulting layer provides UserService, Database, AND Logger
* const program = Effect.gen(function*() {
*   const userService = yield* UserService
*   const logger = yield* Logger // Still available!
*   const database = yield* Database // Still available!
*
*   const user = yield* userService.getUser("123")
*   yield* logger.log(`Found user: ${user.name}`)
*
*   return user
* }).pipe(
*   Effect.provide(allServicesLayer)
* )
* Effect.runSync(program) // => { id: "123", name: "DB: SELECT * FROM users WHERE id = 123" }
* logs // => ["[LOG] Looking up user 123", "[LOG] Found user: DB: SELECT * FROM users WHERE id = 123"]
* ```
*
* @see {@link provide} for keeping dependency services private
*
* @stability stable
* @category providing services
* @since 2.0.0
*/
const provideMerge = /*#__PURE__*/ dual(2, (self, that) => provideWith(self, that, (self, that) => merge$3(that, self)));
/**
* Constructs a layer dynamically based on the output of this layer.
*
* **Example** (Creating services from layer output)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer } from "effect"
*
* class Config extends Context.Service<Config, {
*   readonly dbUrl: string
*   readonly logLevel: string
* }>()("Config") {}
*
* class Database extends Context.Service<Database, {
*   readonly query: (sql: string) => Effect.Effect<string>
* }>()("Database") {}
*
* class Logger extends Context.Service<Logger, {
*   readonly log: (msg: string) => Effect.Effect<void>
* }>()("Logger") {}
*
* const logs: Array<string> = []
*
* // Base config layer
* const configLayer = Layer.succeed(Config, {
*   dbUrl: "postgres://localhost:5432/mydb",
*   logLevel: "debug"
* })
*
* // Dynamically create services based on config
* const dynamicServiceLayer = configLayer.pipe(
*   Layer.flatMap((context) => {
*     const config = Context.get(context, Config)
*
*     // Create database layer based on config
*     const dbLayer = Layer.succeed(Database, {
*       query: Effect.fn("Database.query")((sql: string) =>
*         Effect.succeed(
*           `Querying ${config.dbUrl}: ${sql}`
*         ))
*     })
*
*     // Create logger layer based on config
*     const loggerLayer = Layer.succeed(Logger, {
*       log: Effect.fn("Logger.log")((msg: string) =>
*         config.logLevel === "debug"
*           ? Effect.sync(() => logs.push(`[DEBUG] ${msg}`))
*           : Effect.sync(() => logs.push(msg))
*       )
*     })
*
*     // Return combined layer
*     return Layer.mergeAll(dbLayer, loggerLayer)
*   })
* )
*
* // Use the dynamic services
* const program = Effect.gen(function*() {
*   const database = yield* Database
*   const logger = yield* Logger
*
*   yield* logger.log("Starting database query")
*   const result = yield* database.query("SELECT * FROM users")
*
*   return result
* }).pipe(
*   Effect.provide(dynamicServiceLayer)
* )
* Effect.runSync(program) // => "Querying postgres://localhost:5432/mydb: SELECT * FROM users"
* logs // => ["[DEBUG] Starting database query"]
* ```
*
* @stability stable
* @category sequencing
* @since 2.0.0
*/
const flatMap$1 = /*#__PURE__*/ dual(2, (self, f) => fromBuild((memoMap, scope) => flatMap$2(self.build(memoMap, scope), (context) => f(context).build(memoMap, scope))));
/**
* Converts layer construction failures into defects, removing them from the
* layer's error type.
*
* **Details**
*
* Use this only when failures should be treated as unrecoverable defects rather
* than typed errors that callers can handle.
*
* **Example** (Converting layer failures to defects)
*
* ```ts import.meta.vitest
* import { Context, Data, Effect, Exit, Layer } from "effect"
*
* class DatabaseError extends Data.TaggedError("DatabaseError")<{
*   message: string
* }> {}
*
* class Database extends Context.Service<Database, {
*   readonly query: (sql: string) => Effect.Effect<string>
* }>()("Database") {}
*
* // Layer that can fail during construction
* const error = new DatabaseError({ message: "Connection failed" })
* const flakyDatabaseLayer = Layer.effect(
*   Database,
*   Effect.fail(error)
* )
*
* // Convert failures to fiber death - removes error from type
* const reliableDatabaseLayer = flakyDatabaseLayer.pipe(Layer.orDie)
*
* // Now the layer type is Layer<Database, never, never> - no error in type
* const program = Effect.gen(function*() {
*   const database = yield* Database
*   return yield* database.query("SELECT * FROM users")
* }).pipe(
*   Effect.provide(reliableDatabaseLayer)
* )
*
* Effect.runSync(Effect.exit(program)) // => Exit.die(error)
* ```
*
* @stability stable
* @category error handling
* @since 2.0.0
*/
const orDie$1 = (self) => fromBuildUnsafe((memoMap, scope) => orDie$2(self.build(memoMap, scope)));
/**
* Creates a fresh version of this layer that will not be shared.
*
* **When to use**
*
* Use when you need two parts of an application to receive separate instances
* of a resource, such as two independent client sessions.
*
* **Gotchas**
*
* Do not use it just to work around confusing composition. By default, sharing
* the same layer value is usually the desired behavior.
*
* **Example** (Creating non-shared layer instances)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer, Ref } from "effect"
*
* class Counter extends Context.Service<Counter, {
*   readonly id: number
* }>()("Counter") {}
*
* class Left extends Context.Service<Left, {
*   readonly counterId: number
* }>()("Left") {}
*
* class Right extends Context.Service<Right, {
*   readonly counterId: number
* }>()("Right") {}
*
* const leftLayer = Layer.effect(Left, Effect.gen(function*() {
*   const counter = yield* Counter
*   return { counterId: counter.id }
* }))
*
* const rightLayer = Layer.effect(Right, Effect.gen(function*() {
*   const counter = yield* Counter
*   return { counterId: counter.id }
* }))
*
* const compareIds = Effect.gen(function*() {
*   const left = yield* Left
*   const right = yield* Right
*   return left.counterId === right.counterId
* })
*
* const program = Effect.gen(function*() {
*   const nextId = yield* Ref.make(0)
*
*   const counterLayer = Layer.effect(Counter, Effect.gen(function*() {
*     const id = yield* Ref.updateAndGet(nextId, (n) => n + 1)
*     return { id }
*   }))
*
*   const shared = Layer.merge(
*     Layer.provide(leftLayer, counterLayer),
*     Layer.provide(rightLayer, counterLayer)
*   )
*
*   const sharedResult = yield* Effect.provide(compareIds, shared)
*
*   const freshCounterLayer = Layer.fresh(counterLayer)
*   const fresh = Layer.merge(
*     Layer.provide(leftLayer, freshCounterLayer),
*     Layer.provide(rightLayer, freshCounterLayer)
*   )
*
*   const freshResult = yield* Effect.provide(compareIds, fresh)
*
*   return { shared: sharedResult, fresh: freshResult }
* })
*
* await Effect.runPromise(program) // => { shared: true, fresh: false }
* ```
*
* @stability stable
* @category layers
* @since 2.0.0
*/
const fresh = (self) => fromBuildUnsafe((_, scope) => self.build(makeMemoMapUnsafe(), scope));
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Clock.js
/**
* Returns an Effect that succeeds with the current Unix time in milliseconds.
*
* **When to use**
*
* Use to create wall-clock timestamps from the active `Clock` service with
* millisecond precision.
*
* **Gotchas**
*
* The value can move backward or forward when the system wall clock is
* corrected, so it is not suitable for measuring elapsed time.
*
* **Example** (Reading milliseconds)
*
* ```ts import.meta.vitest
* import { Clock, Effect } from "effect"
*
* const testClock: Clock.Clock = {
*   currentTimeMillisUnsafe: () => 1_000,
*   currentTimeMillis: Effect.succeed(1_000),
*   monotonicTimeNanosUnsafe: () => 1_000_000_000n,
*   monotonicTimeNanos: Effect.succeed(1_000_000_000n),
*   currentTimeNanosUnsafe: () => 1_000_000_000n,
*   currentTimeNanos: Effect.succeed(1_000_000_000n),
*   sleep: () => Effect.void
* }
*
* await Effect.runPromise(Effect.provideService(Clock.currentTimeMillis, Clock.Clock, testClock)) // => 1_000
* ```
*
* @see {@link currentTimeNanos} for nanosecond precision
* @see {@link monotonicTimeNanos} for measuring elapsed time
* @see {@link clockWith} for accessing the full Clock service
*
* @stability stable
* @category accessors
* @since 2.0.0
*/
const currentTimeMillis = currentTimeMillis$1;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/dateTime.js
/** @internal */
const TypeId$26 = "~effect/DateTime";
/** @internal */
const TimeZoneTypeId = "~effect/DateTime/TimeZone";
const Proto$8 = {
	[TypeId$26]: TypeId$26,
	pipe() {
		return pipeArguments(this, arguments);
	},
	[NodeInspectSymbol]() {
		return this.toString();
	},
	toJSON() {
		return toDateUtc$1(this).toJSON();
	}
};
({ ...Proto$8 });
({ ...Proto$8 });
const ProtoTimeZone = {
	[TimeZoneTypeId]: TimeZoneTypeId,
	[NodeInspectSymbol]() {
		return this.toString();
	}
};
({ ...ProtoTimeZone });
({ ...ProtoTimeZone });
/** @internal */
const toDateUtc$1 = (self) => new Date(self.epochMilliseconds);
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/random.js
/** @internal */
const nextBetween = (min, max, draw) => {
	const value = draw * (max - min) + min;
	if (value !== max || min >= max || !Number.isFinite(max)) return value;
	if (max === 0) return -Number.MIN_VALUE;
	const view = /* @__PURE__ */ new DataView(/* @__PURE__ */ new ArrayBuffer(8));
	view.setFloat64(0, max);
	const bits = view.getBigUint64(0);
	view.setBigUint64(0, max > 0 ? bits - BigInt(1) : bits + BigInt(1));
	return view.getFloat64(0);
};
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Pull.js
/**
* Models one low-level pull step for stream-like consumers.
*
* A `Pull<A, E, Done, R>` is an `Effect` that can produce one `A`, fail with an
* ordinary error `E`, or signal end-of-input with `Cause.Done<Done>`. The
* separate done signal lets low-level consumers distinguish normal completion
* from failure. This module includes type extractors and helpers for detecting,
* filtering, catching, converting, and matching done signals separately from
* ordinary failures.
*
* @stability stable
* @since 4.0.0
*/
/**
* Handles `Cause.Done` failures in an effect while leaving ordinary failures
* in the error channel.
*
* **When to use**
*
* Use to recover from a `Cause.Done` completion signal in an effect, such as
* turning a pull leftover value into a successful recovery effect while
* preserving ordinary failures.
*
* **Details**
*
* The handler receives the done leftover value and may recover with a new
* effect. Non-done errors are preserved.
*
* @see {@link matchEffect} for handling success, ordinary failure, and done outcomes explicitly
* @see {@link filterDoneLeftover} for extracting a done leftover from an existing `Cause`
*
* @stability stable
* @category error handling
* @since 4.0.0
*/
const catchDone = /*#__PURE__*/ dual(2, (effect, f) => catchCauseFilter(effect, filterDoneLeftover, (l) => f(l)));
/**
* Checks whether a Cause contains any done errors.
*
* **When to use**
*
* Use when you need to test whether a pull failure cause represents normal
* completion and only need a boolean result.
*
* @see {@link isDoneFailure} for checking a single `Cause.Reason`
* @see {@link filterDone} for extracting the `Cause.Done` value from a `Cause`
* @see {@link filterNoDone} for selecting causes with no done failures
*
* @stability stable
* @category predicates
* @since 4.0.0
*/
const isDoneCause = (cause) => cause.reasons.some(isDoneFailure);
/**
* Checks whether a `Cause.Reason` is a `Fail` reason whose error is a
* `Cause.Done` signal.
*
* **When to use**
*
* Use when you need to identify done completion reasons while traversing
* `cause.reasons`, before handling ordinary failures.
*
* @see {@link isDoneCause} for checking an entire `Cause` for any done reason
* @see {@link filterDone} for extracting the `Cause.Done` value from a `Cause`
*
* @stability stable
* @category guards
* @since 4.0.0
*/
const isDoneFailure = (failure) => failure._tag === "Fail" && isDone$1(failure.error);
/**
* Finds a `Cause.Done` failure in a `Cause`.
*
* **When to use**
*
* Use to separate `Cause.Done` completion from ordinary causes while preserving
* the typed done value.
*
* **Details**
*
* Returns a successful `Result` with the `Cause.Done` value when the cause
* contains a done signal and no other failures besides interruptions. When the
* done signal was merged with a real failure (for example a failing
* finalizer), the `Result` fails with the remaining cause, stripped of the
* done signal. Without a done signal the `Result` fails with the original
* cause.
*
* @stability stable
* @category filtering
* @since 4.0.0
*/
const filterDone = (cause) => {
	let done;
	let hasFailure = false;
	for (const reason of cause.reasons) if (isDoneFailure(reason)) done ??= reason.error;
	else if (reason._tag !== "Interrupt") hasFailure = true;
	if (done === void 0) return fail$6(cause);
	return hasFailure ? fail$6(fromReasons(cause.reasons.filter((reason) => !isDoneFailure(reason)))) : succeed$6(done);
};
/**
* Filters a Cause to extract the leftover value from done errors.
*
* **When to use**
*
* Use to extract only the leftover value carried by a `Cause.Done` completion
* signal.
*
* @stability stable
* @category filtering
* @since 4.0.0
*/
const filterDoneLeftover = (cause) => {
	const done = filterDone(cause);
	return isFailure$1(done) ? done : succeed$6(done.success.value);
};
/**
* Converts a `Cause` into an `Exit`, treating `Cause.Done` as successful
* completion.
*
* **When to use**
*
* Use to produce an `Exit` for finalizing a low-level pull workflow when a
* `Cause.Done` signal should be treated as success and any remaining cause
* should fail.
*
* **Details**
*
* If the done signal is the only failure in the cause, its leftover becomes
* the successful value. Otherwise the non-done cause becomes the failure
* cause.
*
* @see {@link filterDone} for extracting the done signal without converting the cause to an `Exit`
* @see {@link matchEffect} for handling `Pull` success, failure, and done outcomes directly
*
* @stability stable
* @category converting
* @since 4.0.0
*/
const doneExitFromCause = (cause) => {
	const halt = filterDone(cause);
	return !isFailure$1(halt) ? succeed$4(halt.success.value) : failCause$2(halt.failure);
};
/**
* Pattern matches on a Pull, handling success, failure, and done cases.
*
* **When to use**
*
* Use to handle all three `Pull` outcomes with effectful handlers.
*
* **Example** (Matching Pull outcomes)
*
* ```ts import.meta.vitest
* import { Cause, Effect, Pull } from "effect"
*
* const pull = Cause.done("stream ended")
*
* const result = Pull.matchEffect(pull, {
*   onSuccess: (value) => Effect.succeed(`Got value: ${value}`),
*   onFailure: (cause) => Effect.succeed(`Got error: ${cause}`),
*   onDone: (leftover) => Effect.succeed(`Stream halted with: ${leftover}`)
* })
*
* await Effect.runPromise(result) // => "Stream halted with: stream ended"
* ```
*
* @stability stable
* @category pattern matching
* @since 4.0.0
*/
const matchEffect$1 = /*#__PURE__*/ dual(2, (self, options) => matchCauseEffect$1(self, {
	onSuccess: options.onSuccess,
	onFailure: (cause) => {
		const halt = filterDone(cause);
		return !isFailure$1(halt) ? options.onDone(halt.success.value) : options.onFailure(halt.failure);
	}
}));
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/layer.js
const provideLayer = (self, layer, options) => scopedWith$1((scope) => flatMap$2(options?.local ? buildWithMemoMap(layer, makeMemoMapUnsafe(), scope) : buildWithScope(layer, scope), (context) => provideContext$1(self, context)));
/** @internal */
const provide$2 = /*#__PURE__*/ dual((args) => isEffect$1(args[0]), (self, source, options) => isContext$1(source) ? provideContext$1(self, source) : provideLayer(self, Array.isArray(source) ? mergeAll(...source) : source, options));
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Effect.js
/**
* Checks whether a value is an `Effect`.
*
* **Example** (Checking whether a value is an Effect)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* Effect.isEffect(Effect.succeed(1)) // => true
* Effect.isEffect("hello") // => false
* ```
*
* @stability stable
* @category guards
* @since 2.0.0
*/
const isEffect = isEffect$1;
/**
* Executes an effectful operation for each element in an `Iterable`.
*
* **When to use**
*
* Use to traverse an iterable with an effectful function while preserving
* element order in the collected results.
*
* **Details**
*
* The `forEach` function applies a provided operation to each element in the
* iterable, producing a new effect that returns an array of results.
*
* If any effect fails, the iteration stops immediately (short-circuiting), and
* the error is propagated.
*
* Concurrency:
*
* The `concurrency` option controls how many operations are performed
* concurrently. By default, the operations are performed sequentially.
*
* Discarding Results:
*
* If the `discard` option is set to `true`, the intermediate results are not
* collected, and the final result of the operation is `void`.
*
* **Example** (Mapping over an iterable with effects)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* const result = Effect.forEach(
*   [1, 2, 3, 4, 5],
*   (n, index) =>
*     Effect.sync(() => { output.push(`Currently at index ${index}`) }).pipe(Effect.as(n * 2))
* )
*
* void output.push(await Effect.runPromise(result))
* output // => ["Currently at index 0", "Currently at index 1", "Currently at index 2", "Currently at index 3", "Currently at index 4", [2, 4, 6, 8, 10]]
* ```
*
* **Example** (Running effects without collecting results)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* // Apply effects but discard the results
* const result = Effect.forEach(
*   [1, 2, 3, 4, 5],
*   (n, index) =>
*     Effect.sync(() => { output.push(`Currently at index ${index}`) }).pipe(Effect.as(n * 2)),
*   { discard: true }
* )
*
* void output.push(await Effect.runPromise(result))
* output // => ["Currently at index 0", "Currently at index 1", "Currently at index 2", "Currently at index 3", "Currently at index 4", undefined]
* ```
*
* @see {@link all} for combining multiple effects into one.
* @stability stable
* @category collecting
* @since 2.0.0
*/
const forEach$1 = forEach$2;
/**
* Executes a body effect repeatedly while a condition holds true.
*
* **Example** (Repeating an effectful loop)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* let counter = 0
*
* const program = Effect.whileLoop({
*   while: () => counter < 5,
*   body: () => Effect.sync(() => ++counter),
*   step: (n) => void output.push(`Current count: ${n}`)
* })
*
* await Effect.runPromise(program)
* output // => ["Current count: 1", "Current count: 2", "Current count: 3", "Current count: 4", "Current count: 5"]
* ```
*
* @stability stable
* @category repetition
* @since 2.0.0
*/
const whileLoop = whileLoop$1;
/**
* Creates an `Effect` from an asynchronous computation that may throw or
* reject, mapping failures into the error channel.
*
* **When to use**
*
* Use when you need to perform asynchronous operations that might fail, such
* as fetching data from an API, and want thrown exceptions or rejected promises
* captured as Effect errors.
*
* **Details**
*
* The promise thunk is evaluated when the effect runs. If it returns a promise
* that resolves, the resolved value becomes the success value. If the thunk
* throws before returning a promise, or if the returned promise rejects, the
* thrown or rejected value is mapped into the error channel.
*
* Passing the thunk directly maps failures to {@link Cause.UnknownError}.
* Passing `{ try, catch }` uses `catch` to map failures to an error of type
* `E`.
*
* The thunk receives an `AbortSignal` that is aborted if the effect is
* interrupted. The underlying asynchronous operation only stops if it observes
* that signal.
*
* **Gotchas**
*
* If `catch` throws while mapping the error, that thrown value is treated as a
* defect. Return the error value you want in the error channel instead of
* throwing it.
*
* **Example** (Wrapping a fetch request that may fail)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const getTodo = (id: number) =>
*   Effect.tryPromise(() => Promise.resolve({ id, completed: false }))
*
* //      ┌─── Effect<{ id: number; completed: boolean }, UnknownError, never>
* //      ▼
* const program = getTodo(1)
* await Effect.runPromise(program) // => { id: 1, completed: false }
* ```
*
* **Example** (Mapping Promise rejections to a tagged error)
*
* ```ts import.meta.vitest
* import { Data, Effect } from "effect"
*
* class TodoFetchError extends Data.TaggedError("TodoFetchError")<{ readonly cause: unknown }> {}
*
* const getTodo = (id: number) =>
*   Effect.tryPromise({
*     try: () => Promise.reject(`Todo ${id} is unavailable`),
*     // remap the error
*     catch: (cause) => new TodoFetchError({ cause })
*   })
*
* //      ┌─── Effect<never, TodoFetchError, never>
* //      ▼
* const program = Effect.flip(getTodo(1))
* const error = await Effect.runPromise(program)
* error._tag // => "TodoFetchError"
* ```
*
* @see {@link promise} if the effectful computation is asynchronous and does not throw errors.
* @stability stable
* @category constructors
* @since 2.0.0
*/
const tryPromise = tryPromise$1;
/**
* Creates an `Effect` that always succeeds with a given value.
*
* **When to use**
*
* Use when an effect should complete successfully with a specific value without any errors
* or external dependencies.
*
* **Example** (Creating a successful effect)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* // Creating an effect that represents a successful scenario
* //
* //      ┌─── Effect<number, never, never>
* //      ▼
* const success = Effect.succeed(42)
* Effect.runSync(success) // => 42
* ```
*
* @see {@link fail} to create an effect that represents a failure.
* @stability stable
* @category constructors
* @since 2.0.0
*/
const succeed$1 = succeed$5;
/**
* Creates an `Effect` lazily, delaying construction until it is needed.
*
* **When to use**
*
* Use when you need to defer the evaluation of an effect until it is required.
*
* **Details**
*
* `suspend` takes a thunk that represents an effect and delays creating it
* until the suspended effect is evaluated. This is useful for optimizing
* expensive computations, managing circular dependencies such as recursive
* functions, and helping TypeScript unify return types when branches construct
* different effects. Any side effects or scoped captures inside the thunk are
* re-executed on each invocation.
*
* **Example** (Lazily evaluating side effects)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* let i = 0
*
* const bad = Effect.succeed(i++)
*
* const good = Effect.suspend(() => Effect.succeed(i++))
*
* Effect.runSync(bad) // => 0
* Effect.runSync(bad) // => 0
*
* Effect.runSync(good) // => 1
* Effect.runSync(good) // => 2
* ```
*
* **Example** (Suspending recursive Fibonacci evaluation)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const blowsUp = (n: number): Effect.Effect<number> =>
*   n < 2
*     ? Effect.succeed(1)
*     : Effect.zipWith(blowsUp(n - 1), blowsUp(n - 2), (a, b) => a + b)
*
* // console.log(Effect.runSync(blowsUp(32)))
* // crash: JavaScript heap out of memory
*
* const allGood = (n: number): Effect.Effect<number> =>
*   n < 2
*     ? Effect.succeed(1)
*     : Effect.zipWith(
*         Effect.suspend(() => allGood(n - 1)),
*         Effect.suspend(() => allGood(n - 2)),
*         (a, b) => a + b
*       )
*
* Effect.runSync(allGood(16)) // => 1597
* ```
*
* **Example** (Helping TypeScript infer recursive effect types)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* //   Without suspend, TypeScript may struggle with type inference.
* //   Inferred type:
* //     (a: number, b: number) =>
* //       Effect<never, Error, never> | Effect<number, never, never>
* const withoutSuspend = (a: number, b: number) =>
*   b === 0
*     ? Effect.fail(new Error("Cannot divide by zero"))
*     : Effect.succeed(a / b)
*
* //   Using suspend to unify return types.
* //   Inferred type:
* //     (a: number, b: number) => Effect<number, Error, never>
* const withSuspend = (a: number, b: number) =>
*   Effect.suspend(() =>
*     b === 0
*       ? Effect.fail(new Error("Cannot divide by zero"))
*       : Effect.succeed(a / b)
*   )
*
* Effect.runSync(withSuspend(6, 2)) // => 3
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const suspend$2 = suspend$3;
/**
* Creates an `Effect` that represents a synchronous side-effectful computation.
*
* **When to use**
*
* Use when you need to wrap a synchronous side-effectful operation that is not
* expected to throw.
*
* **Details**
*
* The provided function is evaluated lazily when the effect runs.
*
* **Gotchas**
*
* The function must not throw. If it throws, the thrown value is treated as a
* defect, not as a typed failure. Use `try` when throwing is expected.
*
* **Example** (Capturing synchronous logging in an Effect)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* const log = (message: string) =>
*   Effect.sync(() => {
*     void output.push(message) // side effect
*   })
*
* //      ┌─── Effect<void, never, never>
* //      ▼
* const program = log("Hello, World!")
* Effect.runSync(program)
* output // => ["Hello, World!"]
* ```
*
* @see {@link try_ | try} for a version that can handle failures.
* @stability stable
* @category constructors
* @since 2.0.0
*/
const sync = sync$1;
const void_ = void_$2;
/**
* Creates an `Effect` from a callback-based asynchronous API.
*
* **When to use**
*
* Use when you need to integrate APIs that complete through callbacks instead
* of returning a `Promise`.
*
* **Details**
*
* The registration function receives a `resume` callback and, when requested,
* an `AbortSignal`. Call `resume` at most once with the effect that should
* complete the fiber; later calls are ignored. Return an optional cleanup
* effect from the registration function to run if the fiber is interrupted.
*
* **Example** (Integrating callback APIs)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* const fromCallback = (message: string) =>
*   Effect.callback<void>((resume) => {
*     queueMicrotask(() => {
*       void output.push(message)
*       resume(Effect.void)
*     })
*   })
*
* await Effect.runPromise(fromCallback("callback completed"))
* output // => ["callback completed"]
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const callback$1 = callback$2;
/**
* Provides a way to write effectful code using generator functions, simplifying
* control flow and error handling.
*
* **When to use**
*
* Use when you want to write effectful code that looks and behaves like
* synchronous code, while still handling asynchronous tasks, errors, and complex
* control flow such as loops and conditions.
*
* Generator functions work similarly to `async/await` but keep errors,
* requirements, and interruption in the Effect type. You can `yield*` values
* from effects and return the final result at the end.
*
* **Example** (Sequencing effects with generators)
*
* ```ts import.meta.vitest
* import { Data, Effect } from "effect"
*
* class DiscountRateError extends Data.TaggedError("DiscountRateError")<{}> {}
*
* const addServiceCharge = (amount: number) => amount + 1
*
* const applyDiscount = (
*   total: number,
*   discountRate: number
* ): Effect.Effect<number, DiscountRateError> =>
*   discountRate === 0
*     ? Effect.fail(new DiscountRateError())
*     : Effect.succeed(total - (total * discountRate) / 100)
*
* const fetchTransactionAmount = Effect.promise(() => Promise.resolve(100))
*
* const fetchDiscountRate = Effect.promise(() => Promise.resolve(5))
*
* export const program = Effect.gen(function*() {
*   const transactionAmount = yield* fetchTransactionAmount
*   const discountRate = yield* fetchDiscountRate
*   const discountedAmount = yield* applyDiscount(
*     transactionAmount,
*     discountRate
*   )
*   const finalAmount = addServiceCharge(discountedAmount)
*   return `Final amount to charge: ${finalAmount}`
* })
*
* await Effect.runPromise(program) // => "Final amount to charge: 96"
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const gen = gen$1;
/**
* Creates an `Effect` that represents a recoverable error.
*
* **When to use**
*
* Use to explicitly signal a recoverable error in an `Effect`.
*
* **Details**
*
* The error keeps propagating unless it is handled. You can handle tagged
* errors with functions like {@link catchTag} or {@link catchTags}.
*
* **Example** (Creating a failed effect)
*
* ```ts import.meta.vitest
* import { Data, Effect } from "effect"
*
* class OperationFailedError extends Data.TaggedError("OperationFailedError")<{}> {}
*
* //      ┌─── Effect<never, OperationFailedError, never>
* //      ▼
* const failure = Effect.fail(
*   new OperationFailedError()
* )
* Effect.runSync(Effect.flip(failure))._tag // => "OperationFailedError"
* ```
*
* @see {@link succeed} to create an effect that represents a successful value.
* @stability stable
* @category constructors
* @since 2.0.0
*/
const fail$2 = fail$5;
/**
* Creates an `Effect` that represents a failure with a specific `Cause`.
*
* **When to use**
*
* Use when you already have a full `Cause` and need to preserve defects,
* interruptions, annotations, or combined failures in the effect's failure
* channel.
*
* **Details**
*
* This function allows you to create effects that fail with complex error
* structures, including multiple errors, defects, interruptions, and more.
*
* **Example** (Failing with a full Cause)
*
* ```ts import.meta.vitest
* import { Cause, Effect } from "effect"
*
* const program = Effect.failCause(
*   Cause.fail("Network error")
* )
*
* Effect.runSync(Effect.flip(program)) // => "Network error"
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const failCause$1 = failCause$3;
/**
* Creates an `Effect` that represents a failure with a `Cause` computed lazily.
*
* **When to use**
*
* Use to defer computing a full `Cause` until the effect is run.
*
* **Details**
*
* The cause-producing function is evaluated each time the effect is executed.
*
* **Example** (Lazily creating a Cause)
*
* ```ts import.meta.vitest
* import { Cause, Effect } from "effect"
*
* const program = Effect.failCauseSync(() =>
*   Cause.fail("Error computed at runtime")
* )
*
* Effect.runSync(Effect.flip(program)) // => "Error computed at runtime"
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const failCauseSync = failCauseSync$1;
/**
* Creates an effect that terminates a fiber with a specified error.
*
* **When to use**
*
* Use when you need an `Effect` to report an unrecoverable defect instead of a
* typed error.
*
* **Details**
*
* The `die` function is used to signal a defect, which represents a critical
* and unexpected error in the code. When invoked, it produces an effect that
* does not handle the error and instead terminates the fiber.
*
* The error channel of the resulting effect is of type `never`, indicating that
* it cannot recover from this failure.
*
* **Example** (Failing on division by zero)
*
* ```ts import.meta.vitest
* import { Effect, Exit } from "effect"
*
* const defect = new Error("Cannot divide by zero")
* const divide = (a: number, b: number) =>
*   b === 0
*     ? Effect.die(defect)
*     : Effect.succeed(a / b)
*
* //      ┌─── Effect<number, never, never>
* //      ▼
* const program = divide(1, 0)
*
* Effect.runSyncExit(program) // => Exit.die(defect)
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const die = die$2;
const try_ = try_$1;
/**
* Provides access to the current fiber within an effect computation.
*
* **Example** (Reading the current fiber)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const program = Effect.withFiber((fiber) => Effect.succeed(typeof fiber.id))
*
* Effect.runSync(program) // => "number"
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const withFiber = withFiber$1;
/**
* Converts a `Result` to an `Effect`.
*
* **Example** (Converting a Result into an Effect)
*
* ```ts import.meta.vitest
* import { Effect, Result } from "effect"
* const output: Array<unknown> = []
*
* const success = Result.succeed(42)
* const failure = Result.fail("Something went wrong")
*
* const effect1 = Effect.fromResult(success)
* const effect2 = Effect.fromResult(failure)
*
* void output.push(Effect.runSync(effect1))
* void output.push(Effect.runSync(Effect.flip(effect2)))
* output // => [42, "Something went wrong"]
* ```
*
* @stability stable
* @category converting
* @since 4.0.0
*/
const fromResult = fromResult$1;
/**
* Chains effects to produce new `Effect` instances, useful for combining
* operations that depend on previous results.
*
* **When to use**
*
* Use when you need to chain multiple effects, ensuring that each
* step produces a new `Effect` while flattening any nested effects that may
* occur.
*
* **Details**
*
* `flatMap` lets you sequence effects so that the result of one effect can be
* used in the next step. It is similar to `flatMap` used with arrays but works
* specifically with `Effect` instances, allowing you to avoid deeply nested
* effect structures.
*
* Since effects are immutable, `flatMap` always returns a new effect instead of
* changing the original one.
*
* **Example** (Choosing flatMap syntax variants)
*
* ```ts import.meta.vitest
* import { Effect, pipe } from "effect"
* const output: Array<unknown> = []
*
* const myEffect = Effect.succeed(1)
* const transformation = (n: number) => Effect.succeed(n + 1)
*
* const flatMappedWithPipe = pipe(myEffect, Effect.flatMap(transformation))
* const flatMappedWithDataFirst = Effect.flatMap(myEffect, transformation)
* const flatMappedWithMethod = myEffect.pipe(Effect.flatMap(transformation))
*
* void output.push(Effect.runSync(Effect.all([
*   flatMappedWithPipe,
*   flatMappedWithDataFirst,
*   flatMappedWithMethod
* ])))
* output // => [[2, 2, 2]]
* ```
*
* **Example** (Sequencing dependent effects)
*
* ```ts import.meta.vitest
* import { Data, Effect, pipe } from "effect"
*
* class DiscountRateError extends Data.TaggedError("DiscountRateError")<{}> {}
*
* // Function to apply a discount safely to a transaction amount
* const applyDiscount = (
*   total: number,
*   discountRate: number
* ): Effect.Effect<number, DiscountRateError> =>
*   discountRate === 0
*     ? Effect.fail(new DiscountRateError())
*     : Effect.succeed(total - (total * discountRate) / 100)
*
* // Simulated asynchronous task to fetch a transaction amount from database
* const fetchTransactionAmount = Effect.promise(() => Promise.resolve(100))
*
* // Chaining the fetch and discount application using `flatMap`
* const finalAmount = pipe(
*   fetchTransactionAmount,
*   Effect.flatMap((amount) => applyDiscount(amount, 5))
* )
*
* await Effect.runPromise(finalAmount) // => 95
* ```
*
* @see {@link tap} for a version that ignores the result of the effect.
* @stability stable
* @category sequencing
* @since 2.0.0
*/
const flatMap = flatMap$2;
/**
* Flattens an `Effect` that produces another `Effect` into a single effect.
*
* **Example** (Flattening nested effects)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* const nested = Effect.succeed(Effect.succeed("hello"))
*
* const program = Effect.gen(function*() {
*   const value = yield* Effect.flatten(nested)
*   yield* Effect.sync(() => { output.push(value) })
* })
*
* Effect.runSync(program)
* output // => ["hello"]
* ```
*
* @stability stable
* @category sequencing
* @since 2.0.0
*/
const flatten = flatten$1;
/**
* Runs this effect and then runs another effect, optionally using the first
* effect's success value to choose the next effect.
*
* **When to use**
*
* Use when you need one effect to run after another and the second effect may
* depend on the first effect's success value.
*
* **Details**
*
* When the second argument is an `Effect`, the first success value is discarded
* and the returned effect produces the second effect's value. When the second
* argument is a function, it receives the first success value and must return
* the next `Effect`.
*
* Failures or requirements from either effect are preserved in the returned
* effect.
*
* **Example** (Choosing andThen syntax variants)
*
* ```ts import.meta.vitest
* import { Effect, pipe } from "effect"
* const output: Array<unknown> = []
*
* const myEffect = Effect.succeed(1)
* const anotherEffect = Effect.succeed("done")
*
* const transformedWithPipe = pipe(myEffect, Effect.andThen(anotherEffect))
* const transformedWithDataFirst = Effect.andThen(myEffect, anotherEffect)
* const transformedWithMethod = myEffect.pipe(Effect.andThen(anotherEffect))
*
* void output.push(Effect.runSync(Effect.all([
*   transformedWithPipe,
*   transformedWithDataFirst,
*   transformedWithMethod
* ])))
* output // => [['done', 'done', 'done']]
* ```
*
* **Example** (Sequencing a discount calculation after fetching a total)
*
* ```ts import.meta.vitest
* import { Data, Effect, pipe } from "effect"
*
* class DiscountRateError extends Data.TaggedError("DiscountRateError")<{}> {}
*
* // Function to apply a discount safely to a transaction amount
* const applyDiscount = (
*   total: number,
*   discountRate: number
* ): Effect.Effect<number, DiscountRateError> =>
*   discountRate === 0
*     ? Effect.fail(new DiscountRateError())
*     : Effect.succeed(total - (total * discountRate) / 100)
*
* // Simulated asynchronous task to fetch a transaction amount from database
* const fetchTransactionAmount = Effect.promise(() => Promise.resolve(100))
*
* // Using Effect.map and Effect.flatMap
* const result1 = pipe(
*   fetchTransactionAmount,
*   Effect.map((amount) => amount * 2),
*   Effect.flatMap((amount) => applyDiscount(amount, 5))
* )
*
* await Effect.runPromise(result1) // => 190
*
* // Using Effect.andThen
* const result2 = pipe(
*   fetchTransactionAmount,
*   Effect.andThen((amount) => Effect.succeed(amount * 2)),
*   Effect.andThen((amount) => applyDiscount(amount, 5))
* )
*
* await Effect.runPromise(result2) // => 190
* ```
*
* @stability stable
* @category sequencing
* @since 2.0.0
*/
const andThen = andThen$1;
/**
* Runs a side effect with the result of an effect without changing the original
* value.
*
* **When to use**
*
* Use when you need to run an effectful observation, such as logging or
* tracking, while passing the original success value to the next step.
*
* **Details**
*
* `tap` works similarly to `flatMap`, but it ignores the result of the function
* passed to it. The value from the previous effect remains available for the
* next part of the chain. Note that if the side effect fails, the entire chain
* will fail too.
*
* **Example** (Logging a step in a pipeline)
*
* ```ts import.meta.vitest
* import { Data, Effect, pipe } from "effect"
* const output: Array<unknown> = []
*
* class DiscountRateError extends Data.TaggedError("DiscountRateError")<{}> {}
*
* // Function to apply a discount safely to a transaction amount
* const applyDiscount = (
*   total: number,
*   discountRate: number
* ): Effect.Effect<number, DiscountRateError> =>
*   discountRate === 0
*     ? Effect.fail(new DiscountRateError())
*     : Effect.succeed(total - (total * discountRate) / 100)
*
* // Simulated asynchronous task to fetch a transaction amount from database
* const fetchTransactionAmount = Effect.promise(() => Promise.resolve(100))
*
* const finalAmount = pipe(
*   fetchTransactionAmount,
*   // Log the fetched transaction amount
*   Effect.tap((amount) => Effect.sync(() => { output.push(`Apply a discount to: ${amount}`) })),
*   // `amount` is still available!
*   Effect.flatMap((amount) => applyDiscount(amount, 5))
* )
*
* void output.push(await Effect.runPromise(finalAmount))
* output // => ["Apply a discount to: 100", 95]
* ```
*
* @stability stable
* @category sequencing
* @since 2.0.0
*/
const tap = tap$1;
/**
* Converts both success and failure of an `Effect` into a `Result` type.
*
* **When to use**
*
* Use when you want an `Effect`'s typed failures to be handled as `Result`
* data while preserving the original error value.
*
* **Details**
*
* This function converts an effect that may fail into an effect that always
* succeeds, wrapping the outcome in a `Result` type. The result will be
* `Result.Failure` if the effect fails, containing the recoverable error, or
* `Result.Success` if it succeeds, containing the result.
*
* Using this function, you can handle recoverable errors explicitly without
* causing the effect to fail. This is particularly useful in scenarios where
* you want to chain effects and manage both success and failure in the same
* logical flow.
*
* The resulting effect cannot fail directly because all recoverable failures
* are represented inside the `Result` type.
*
* **Gotchas**
*
* `result` only captures typed, recoverable failures. Defects and
* interruptions are not captured inside the `Result` and still fail the
* effect.
*
* **Example** (Capturing success or failure as Result)
*
* ```ts import.meta.vitest
* import { Effect, Result } from "effect"
*
* const success = Effect.succeed(42)
* const failure = Effect.fail("Something went wrong")
*
* const program1 = Effect.result(success)
* const program2 = Effect.result(failure)
*
* Effect.runSync(program1) // => Result.succeed(42)
*
* Effect.runSync(program2) // => Result.fail("Something went wrong")
* ```
*
* @see {@link option} for a version that uses `Option` instead.
* @see {@link exit} for a version that encapsulates both recoverable errors and defects in an `Exit`.
*
* @stability stable
* @category error handling
* @since 4.0.0
*/
const result = result$1;
/**
* Converts success to `Option.some` and failure to `Option.none`.
*
* **When to use**
*
* Use when you only care whether an effect succeeds and want recoverable
* failures represented as `Option.none`.
*
* **Details**
*
* Success values become `Option.some`, recoverable failures become
* `Option.none`, and defects still fail the effect.
*
* **Gotchas**
*
* `option` only captures typed, recoverable failures as `Option.none`.
* Defects and interruptions are not captured inside the `Option` and still
* fail the effect.
*
* `option` also discards typed failure values. Use `result` if the failure
* value matters.
*
* **Example** (Capturing success or failure as Option)
*
* ```ts import.meta.vitest
* import { Effect, Option } from "effect"
*
* const program = Effect.all([
*   Effect.option(Effect.succeed(1)),
*   Effect.option(Effect.fail("missing"))
* ])
*
* Effect.runSync(program) // => [Option.some(1), Option.none()]
* ```
*
* @see {@link result} for a version that uses `Result` instead.
* @see {@link exit} for a version that encapsulates both recoverable errors and defects in an `Exit`.
*
* @stability stable
* @category error handling
* @since 2.0.0
*/
const option$1 = option$2;
/**
* Transforms an effect to encapsulate both failure and success using the `Exit`
* data type.
*
* **When to use**
*
* Use when you need to inspect the full outcome, including typed failures, defects,
* and interruptions.
*
* **Details**
*
* `exit` wraps an effect's success or failure inside an `Exit` type, allowing
* you to handle both cases explicitly.
*
* The resulting effect cannot fail because the failure is encapsulated within
* the `Exit.Failure` type. The error type is set to `never`, indicating that
* the effect is structured to never fail directly.
*
* **Example** (Capturing completion as Exit)
*
* ```ts import.meta.vitest
* import { Effect, Exit } from "effect"
*
* const success = Effect.succeed(42)
* const failure = Effect.fail("Something went wrong")
*
* const program1 = Effect.exit(success)
* const program2 = Effect.exit(failure)
*
* Effect.runSync(program1) // => Exit.succeed(42)
*
* Effect.runSync(program2) // => Exit.fail("Something went wrong")
* ```
*
* @see {@link option} for a version that uses `Option` instead.
* @see {@link result} for a version that uses `Result` instead.
*
* @stability stable
* @category error handling
* @since 2.0.0
*/
const exit = exit$1;
/**
* Transforms the value inside an effect by applying a function to it.
*
* **When to use**
*
* Use to transform an effect's success value with a function that returns a
* plain value, producing a new effect without changing the original effect's
* typed error or context requirements.
*
* **Details**
*
* `map` takes a function and applies it to the value contained within an
* effect, creating a new effect with the transformed value.
*
* It's important to note that effects are immutable, meaning that the original
* effect is not modified. Instead, a new effect is returned with the updated
* value.
*
* **Example** (Choosing map syntax variants)
*
* ```ts import.meta.vitest
* import { Effect, pipe } from "effect"
* const output: Array<unknown> = []
*
* const myEffect = Effect.succeed(1)
* const transformation = (n: number) => n + 1
*
* const mappedWithPipe = pipe(myEffect, Effect.map(transformation))
* const mappedWithDataFirst = Effect.map(myEffect, transformation)
* const mappedWithMethod = myEffect.pipe(Effect.map(transformation))
*
* void output.push(Effect.runSync(Effect.all([
*   mappedWithPipe,
*   mappedWithDataFirst,
*   mappedWithMethod
* ])))
* output // => [[2, 2, 2]]
* ```
*
* **Example** (Adding a service charge)
*
* ```ts import.meta.vitest
* import { Effect, pipe } from "effect"
*
* const addServiceCharge = (amount: number) => amount + 1
*
* const fetchTransactionAmount = Effect.promise(() => Promise.resolve(100))
*
* const finalAmount = pipe(
*   fetchTransactionAmount,
*   Effect.map(addServiceCharge)
* )
*
* await Effect.runPromise(finalAmount) // => 101
* ```
*
* @see {@link mapError} for a version that operates on the error channel.
* @see {@link mapBoth} for a version that operates on both channels.
* @see {@link flatMap} or {@link andThen} for a version that can return a new effect.
* @stability stable
* @category mapping
* @since 2.0.0
*/
const map$3 = map$5;
/**
* Replaces the value inside an effect with a constant value.
*
* **When to use**
*
* Use to replace a successful value with a constant while preserving failures
* and requirements.
*
* **Details**
*
* `as` allows you to ignore the original value inside an effect and
* replace it with a new constant value.
*
* **Example** (Replacing a success value)
*
* ```ts import.meta.vitest
* import { Effect, pipe } from "effect"
*
* // Replaces the value 5 with the constant "new value"
* const program = pipe(Effect.succeed(5), Effect.as("new value"))
*
* Effect.runSync(program) // => "new value"
* ```
*
* @see {@link map} for deriving the replacement value from the success value
* @see {@link asVoid} for replacing the success value with `void`
*
* @stability stable
* @category mapping
* @since 2.0.0
*/
const as = as$1;
/**
* Maps the success value of an `Effect` to `Some`, preserving failures.
*
* **Example** (Wrapping success in Option.some)
*
* ```ts import.meta.vitest
* import { Effect, Option } from "effect"
*
* const program = Effect.asSome(Effect.succeed(42))
*
* Effect.runSync(program) // => Option.some(42)
* ```
*
* @stability stable
* @category mapping
* @since 2.0.0
*/
const asSome = asSome$1;
/**
* Maps the success value of an `Effect` to `void`, preserving failures.
*
* **Example** (Discarding success values)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const program = Effect.asVoid(Effect.succeed(42))
*
* Effect.runSync(program) // => undefined
* ```
*
* @stability stable
* @category mapping
* @since 2.0.0
*/
const asVoid = asVoid$1;
const catch_ = catch_$1;
/**
* Catches and handles specific errors by their `_tag` field, which is used as a
* discriminator.
*
* **When to use**
*
* Use when you need to recover from one specific tagged error in an effect
* error channel.
*
* **Details**
*
* The error type must have a readonly `_tag` field. `catchTag` matches that
* field and only handles errors with the requested tag.
*
* **Example** (Handling a tagged error)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* class NetworkError {
*   readonly _tag = "NetworkError"
*   constructor(readonly message: string) {}
* }
*
* class ValidationError {
*   readonly _tag = "ValidationError"
*   constructor(readonly message: string) {}
* }
*
* const task: Effect.Effect<string, NetworkError | ValidationError> =
*   Effect.fail(new NetworkError("offline"))
*
* const program = Effect.catchTag(
*   task,
*   "NetworkError",
*   (error) => Effect.succeed(`Recovered from network error: ${error.message}`)
* )
*
* Effect.runSync(program) // => "Recovered from network error: offline"
* ```
*
* @see {@link catchTags} for handling multiple tagged errors in one call
* @see {@link catchIf} for recovering from errors that match a predicate
*
* @stability stable
* @category error handling
* @since 2.0.0
*/
const catchTag = catchTag$1;
/**
* Handles both recoverable and unrecoverable errors by providing a recovery
* effect.
*
* **When to use**
*
* Use when you need to recover from an `Effect` by inspecting the full `Cause`,
* including recoverable failures, defects, and interruptions, instead of only
* the typed error value.
*
* **Details**
*
* When to Recover from Defects:
*
* Defects are unexpected errors that typically shouldn't be recovered from, as
* they often indicate serious issues. However, in some cases, such as
* dynamically loaded plugins, controlled recovery might be needed.
*
* **Example** (Recovering from full failure causes)
*
* ```ts import.meta.vitest
* import { Cause, Effect } from "effect"
* const output: Array<unknown> = []
*
* // An effect that might fail in different ways
* const program = Effect.die("Something went wrong")
*
* // Recover from any cause (including defects)
* const recovered = Effect.catchCause(program, (cause) => {
*   if (Cause.hasDies(cause)) {
*     return Effect.sync(() => { output.push("Caught defect") }).pipe(
*       Effect.as("Recovered from defect")
*     )
*   }
*   return Effect.succeed("Unknown error")
* })
*
* void output.push(Effect.runSync(recovered))
* output // => ["Caught defect", "Recovered from defect"]
* ```
*
* @stability stable
* @category error handling
* @since 4.0.0
*/
const catchCause = catchCause$1;
/**
* Transforms the failure value of an effect without changing its success value.
*
* **When to use**
*
* Use to translate an `Effect`'s typed failures while leaving successful values
* unchanged.
*
* **Details**
*
* Only the failure channel is transformed. The success channel and requirements
* are preserved.
*
* **Example** (Transforming the error channel)
*
* ```ts import.meta.vitest
* import { Data, Effect } from "effect"
*
* class TaskError extends Data.TaggedError("TaskError")<{ readonly message: string }> {}
*
* //      ┌─── Effect<number, string, never>
* //      ▼
* const simulatedTask = Effect.fail("Oh no!").pipe(Effect.as(1))
*
* //      ┌─── Effect<number, TaskError, never>
* //      ▼
* const mapped = Effect.mapError(
*   simulatedTask,
*   (message) => new TaskError({ message })
* )
* Effect.runSync(Effect.flip(mapped)).message // => "Oh no!"
* ```
*
* @see {@link map} for a version that operates on the success channel.
* @see {@link mapBoth} for a version that operates on both channels.
*
* @stability stable
* @category error handling
* @since 2.0.0
*/
const mapError = mapError$1;
/**
* Converts typed failures from the error channel into defects, removing the
* error type from the returned effect.
*
* **When to use**
*
* Use when you need to turn an `Effect` typed failure that represents an
* unrecoverable bug or invalid state into a defect.
*
* **Example** (Converting typed failures into defects)
*
* ```ts import.meta.vitest
* import { Data, Effect, Exit } from "effect"
*
* class DivideByZeroError extends Data.TaggedError("DivideByZeroError")<{}> {}
*
* const divide = (a: number, b: number) =>
*   b === 0
*     ? Effect.fail(new DivideByZeroError())
*     : Effect.succeed(a / b)
*
* //      ┌─── Effect<number, never, never>
* //      ▼
* const program = Effect.orDie(divide(1, 0))
*
* Effect.runSyncExit(program) // => Exit.die(new DivideByZeroError())
* ```
*
* @stability stable
* @category error handling
* @since 2.0.0
*/
const orDie = orDie$2;
/**
* Discards both the success and failure values of an effect.
*
* **When to use**
*
* Use when an effect should run for its side effects while both success and
* failure values are discarded.
*
* **Details**
*
* Use the `log` option to emit the full {@link Cause} when the effect fails,
* and `message` to prepend a custom log message.
*
* **Example** (Discarding success and failure values)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* //      ┌─── Effect<number, string, never>
* //      ▼
* const task = Effect.fail("Uh oh!").pipe(Effect.as(5))
*
* //      ┌─── Effect<void, never, never>
* //      ▼
* const program = task.pipe(Effect.ignore)
* Effect.runSync(program) // => undefined
* ```
*
* **Example** (Logging failures while ignoring results)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const task = Effect.fail("Uh oh!")
*
* const program = task.pipe(Effect.ignore)
* Effect.runSync(program) // => undefined
* ```
*
* @stability stable
* @category error handling
* @since 2.0.0
*/
const ignore = ignore$1;
/**
* Recovers from a typed failure by producing a fallback success value.
*
* **Details**
*
* If the source effect succeeds, its value is preserved. If it fails in the
* error channel, `orElseSucceed` evaluates the fallback with that error and
* succeeds with the returned value, removing the typed error from the returned
* effect.
*
* Defects and interruptions are not recovered by this operator.
*
* **Example** (Replacing failures with a value)
*
* ```ts import.meta.vitest
* import { Effect, Exit } from "effect"
*
* const validate = (age: number): Effect.Effect<number, string> => {
*   if (age < 0) {
*     return Effect.fail("NegativeAgeError")
*   } else if (age < 18) {
*     return Effect.fail("IllegalAgeError")
*   } else {
*     return Effect.succeed(age)
*   }
* }
*
* const program = Effect.orElseSucceed(validate(-1), (error) => error === "IllegalAgeError" ? 18 : 0)
*
* Effect.runSyncExit(program) // => Exit.succeed(0)
* ```
*
* @stability stable
* @category error handling
* @since 2.0.0
*/
const orElseSucceed = orElseSucceed$1;
/**
* Runs an effect with a time limit and represents only the timeout case as
* `Option.none`.
*
* **When to use**
*
* Use when a timeout of an `Effect` should be handled as `Option.none`.
*
* **Details**
*
* If the source effect succeeds before the timeout, the returned effect
* succeeds with `Option.some(value)`. If the timeout wins, the source effect is
* interrupted and the returned effect succeeds with `Option.none`. If the
* source effect fails before the timeout, that failure is preserved.
*
* **Example** (Returning None on timeout)
*
* ```ts import.meta.vitest
* import { Effect, Option } from "effect"
*
* const timedOutEffect = Effect.never.pipe(Effect.timeoutOption(0))
* await Effect.runPromise(timedOutEffect) // => Option.none()
* ```
*
* @see {@link timeout} for a version that raises a `TimeoutError`.
* @see {@link timeoutOrElse} for a version that allows specifying both success and timeout handlers.
*
* @stability stable
* @category delays & timeouts
* @since 3.1.0
*/
const timeoutOption = timeoutOption$1;
/**
* Returns an effect that suspends the current fiber for the specified duration
* without blocking a JavaScript thread.
*
* **Example** (Pausing without blocking)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* const program = Effect.gen(function*() {
*   yield* Effect.sync(() => { output.push("Start") })
*   yield* Effect.sleep(0)
*   yield* Effect.sync(() => { output.push("End") })
* })
*
* await Effect.runPromise(program)
* output // => ["Start", "End"]
* ```
*
* @stability stable
* @category delays & timeouts
* @since 2.0.0
*/
const sleep = sleep$1;
/**
* Races two effects and returns the result of the first one to complete, whether
* it succeeds or fails.
*
* **When to use**
*
* Use when any completion, including failure, should decide the race and
* interrupt the losing effect.
*
* **Details**
*
* The losing effect is interrupted, and `onWinner` can observe the winning fiber.
*
* **Example** (Observing the winning fiber)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* const fastFail = Effect.fail("fast-fail")
* const slowSuccess = Effect.never
*
* const program = Effect.gen(function*() {
*   const message = yield* Effect.match(Effect.raceFirst(fastFail, slowSuccess), {
*     onFailure: (error) => `failed: ${error}`,
*     onSuccess: (value) => `succeeded: ${value}`
*   })
*   yield* Effect.sync(() => { output.push(message) })
* })
*
* await Effect.runPromise(program)
* output // => ["failed: fast-fail"]
* ```
*
* @stability stable
* @category racing
* @since 2.0.0
*/
const raceFirst = raceFirst$1;
/**
* Handles failures with access to the cause and allows performing side effects.
*
* **When to use**
*
* Use when you need to fold an `Effect` with effectful success handlers and
* `Cause`-aware failure handlers.
*
* **Details**
*
* The `matchCauseEffect` function works similarly to {@link matchCause}, but it
* also allows you to perform additional side effects based on the failure
* cause. This function provides access to the complete cause of the failure,
* making it possible to differentiate between various failure types, and allows
* you to respond accordingly while performing side effects (like logging or
* other operations).
*
* **Example** (Effectfully matching on causes)
*
* ```ts import.meta.vitest
* import { Cause, Data, Effect, Result } from "effect"
* const output: Array<unknown> = []
*
* class TaskError extends Data.TaggedError("TaskError")<{ readonly message: string }> {}
*
* const task = Effect.fail(new TaskError({ message: "Task failed" }))
*
* const program = Effect.matchCauseEffect(task, {
*   onFailure: (cause) =>
*     Effect.gen(function*() {
*       if (Cause.hasFails(cause)) {
*         const error = Cause.findError(cause)
*         if (Result.isSuccess(error)) {
*           yield* Effect.sync(() => { output.push(`Handling error: ${error.success.message}`) })
*         }
*         return "recovered from error"
*       } else {
*         yield* Effect.sync(() => { output.push("Handling interruption or defect") })
*         return "recovered from interruption/defect"
*       }
*     }),
*   onSuccess: (value) =>
*     Effect.gen(function*() {
*       yield* Effect.sync(() => { output.push(`Success: ${value}`) })
*       return `processed ${value}`
*     })
* })
*
* void output.push(Effect.runSync(program))
* output // => ["Handling error: Task failed", "recovered from error"]
* ```
*
* @see {@link matchCause} if you don't need side effects and only want to handle the result or failure.
* @see {@link matchEffect} if you don't need to handle the cause of the failure.
*
* @stability stable
* @category pattern matching
* @since 2.0.0
*/
const matchCauseEffect = matchCauseEffect$1;
/**
* Handles both success and failure by running effectful handlers.
*
* **When to use**
*
* Use when you need to handle an `Effect`'s failure or success with handlers
* that return effects.
*
* **Details**
*
* Use `matchEffect` when either branch needs to return an `Effect`, such as
* performing logging, recovery, notification, or other effectful work. The
* returned effect succeeds or fails according to the handler that is run.
*
* **Example** (Matching success and failure with effectful handlers)
*
* ```ts import.meta.vitest
* import { Data, Effect } from "effect"
*
* class ExampleError extends Data.TaggedError("ExampleError")<{ readonly message: string }> {}
*
* const success: Effect.Effect<number, ExampleError> = Effect.succeed(42)
* const failure: Effect.Effect<number, ExampleError> = Effect.fail(
*   new ExampleError({ message: "Uh oh!" })
* )
*
* const program1 = Effect.matchEffect(success, {
*   onFailure: (error) =>
*     Effect.succeed(`failure: ${error.message}`),
*   onSuccess: (value) =>
*     Effect.succeed(`success: ${value}`)
* })
*
* Effect.runSync(program1) // => "success: 42"
*
* const program2 = Effect.matchEffect(failure, {
*   onFailure: (error) =>
*     Effect.succeed(`failure: ${error.message}`),
*   onSuccess: (value) =>
*     Effect.succeed(`success: ${value}`)
* })
*
* Effect.runSync(program2) // => "failure: Uh oh!"
* ```
*
* @see {@link match} if you don't need side effects and only want to handle the
* result or failure.
* @stability stable
* @category pattern matching
* @since 2.0.0
*/
const matchEffect = matchEffect$2;
/**
* Provides dependencies to an effect using layers or a context. Use `options.local`
* to build the layer every time; by default, layers are shared between provide
* calls.
*
* **Example** (Providing dependencies with a layer)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer } from "effect"
*
* interface Database {
*   readonly query: (sql: string) => Effect.Effect<string>
* }
*
* const Database = Context.Service<Database>("Database")
*
* const DatabaseLayer = Layer.succeed(Database)({
*   query: Effect.fn("Database.query")((sql: string) => Effect.succeed(`Result for: ${sql}`))
* })
*
* const program = Effect.gen(function*() {
*   const db = yield* Database
*   return yield* db.query("SELECT * FROM users")
* })
*
* const provided = Effect.provide(program, DatabaseLayer)
*
* await Effect.runPromise(provided) // => "Result for: SELECT * FROM users"
* ```
*
* @stability stable
* @category providing services
* @since 2.0.0
*/
const provide$1 = provide$2;
/**
* Provides a context to an effect, fulfilling its service requirements.
*
* **Details**
*
* This function provides multiple services at once by supplying a context
* that contains all the required services. It removes the provided services
* from the effect's requirements, making them available to the effect.
*
* **Example** (Providing a complete context)
*
* ```ts import.meta.vitest
* import { Context, Effect } from "effect"
* const output: Array<unknown> = []
*
* // Define service keys
* const Logger = Context.Service<{
*   log: (msg: string) => void
* }>("Logger")
* const Database = Context.Service<{
*   query: (sql: string) => string
* }>("Database")
*
* // Create a context with multiple services
* const context = Context.make(Logger, { log: (message) => { output.push(message) } })
*   .pipe(Context.add(Database, { query: () => "result" }))
*
* // An effect that requires both services
* const program = Effect.gen(function*() {
*   const logger = yield* Effect.service(Logger)
*   const db = yield* Effect.service(Database)
*   logger.log("Querying database")
*   return db.query("SELECT * FROM users")
* })
*
* const provided = Effect.provideContext(program, context)
* void output.push(Effect.runSync(provided))
* output // => ["Querying database", "result"]
* ```
*
* @stability stable
* @category providing services
* @since 4.0.0
*/
const provideContext = provideContext$1;
/**
* Optionally accesses a service from the environment.
*
* **When to use**
*
* Use to read an optional dependency from the current context without making
* that dependency part of the effect's required environment.
*
* **Details**
*
* This function attempts to access a service from the environment. If the
* service is available, it returns `Some(service)`. If the service is not
* available, it returns `None`. Unlike `service`, this function does not
* require the service to be present in the environment.
*
* **Example** (Accessing an optional service)
*
* ```ts import.meta.vitest
* import { Context, Effect, Option } from "effect"
* const output: Array<unknown> = []
*
* // Define a service key
* const Logger = Context.Service<{
*   log: (msg: string) => void
* }>("Logger")
*
* // Use serviceOption to optionally access the logger
* const program = Effect.gen(function*() {
*   const maybeLogger = yield* Effect.serviceOption(Logger)
*
*   if (Option.isSome(maybeLogger)) {
*     maybeLogger.value.log("Service is available")
*   } else {
*     void output.push("Service not available")
*   }
* })
*
* Effect.runSync(program)
* output // => ["Service not available"]
* ```
*
* @stability stable
* @category accessors
* @since 2.0.0
*/
const serviceOption = serviceOption$1;
/**
* Provides one concrete service implementation to an effect.
*
* **When to use**
*
* Use to satisfy one service requirement with an already-built implementation.
*
* **Details**
*
* The service requirement identified by the `Context.Key` is removed from the
* effect requirements after the implementation is provided.
*
* **Example** (Providing a service value)
*
* ```ts import.meta.vitest
* import { Context, Effect } from "effect"
* const output: Array<unknown> = []
*
* // Define a service for configuration
* const Config = Context.Service<{
*   apiUrl: string
*   timeout: number
* }>("Config")
*
* const fetchData = Effect.gen(function*() {
*   const config = yield* Effect.service(Config)
*   yield* Effect.sync(() => { output.push(`Fetching from: ${config.apiUrl}`) })
*   yield* Effect.sync(() => { output.push(`Timeout: ${config.timeout}ms`) })
*   return "data"
* })
*
* // Provide the service implementation
* const program = Effect.provideService(fetchData, Config, {
*   apiUrl: "https://api.example.com",
*   timeout: 5000
* })
*
* void output.push(Effect.runSync(program))
* output // => ["Fetching from: https://api.example.com", "Timeout: 5000ms", "data"]
* ```
*
* @see {@link provide} for providing multiple layers to an effect.
* @see {@link provideServiceEffect} for acquiring the service implementation effectfully.
* @see {@link provideContext} for providing a complete context.
* @stability stable
* @category providing services
* @since 2.0.0
*/
const provideService = provideService$1;
/**
* Returns the current scope for resource management.
*
* **Example** (Accessing the current scope)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* const program = Effect.gen(function*() {
*   const currentScope = yield* Effect.scope
*   yield* Effect.sync(() => { output.push("Got scope for resource management") })
*
*   // Use the scope to manually manage resources if needed
*   const resource = yield* Effect.acquireRelease(
*     Effect.sync(() => { output.push("Acquiring resource") }).pipe(Effect.as("resource")),
*     () => Effect.sync(() => { output.push("Releasing resource") })
*   )
*
*   return resource
* })
*
* void output.push(Effect.runSync(Effect.scoped(program)))
* output // => ["Got scope for resource management", "Acquiring resource", "Releasing resource", "resource"]
* ```
*
* @stability stable
* @category resource management
* @since 2.0.0
*/
const scope = scope$1;
/**
* Runs an effect with a scope that closes when the effect completes.
*
* **When to use**
*
* Use to acquire scoped resources for the duration of a single workflow.
*
* **Details**
*
* Finalizers for resources acquired inside the workflow run as soon as the
* workflow completes, whether by success, failure, or interruption.
*
* **Example** (Running a scoped acquisition)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* const resource = Effect.acquireRelease(
*   Effect.sync(() => { output.push("Acquiring resource") }).pipe(Effect.as("resource")),
*   () => Effect.sync(() => { output.push("Releasing resource") })
* )
*
* const program = Effect.scoped(
*   Effect.gen(function*() {
*     const res = yield* resource
*     yield* Effect.sync(() => { output.push(`Using ${res}`) })
*     return res
*   })
* )
*
* Effect.runSync(program)
* output // => ["Acquiring resource", "Using resource", "Releasing resource"]
* ```
*
* @stability stable
* @category resource management
* @since 2.0.0
*/
const scoped = scoped$1;
/**
* Creates a scoped effect by providing access to the scope.
*
* **When to use**
*
* Use when resource acquisition needs direct access to the scope being created,
* for example to register finalizers manually.
*
* **Example** (Working with an explicit scope)
*
* ```ts import.meta.vitest
* import { Effect, Scope } from "effect"
* const output: Array<unknown> = []
*
* const program = Effect.scopedWith((scope) =>
*   Effect.gen(function*() {
*     yield* Effect.sync(() => { output.push("Inside scoped context") })
*
*     // Manually add a finalizer to the scope
*     yield* Scope.addFinalizer(scope, Effect.sync(() => { output.push("Manual finalizer") }))
*
*     // Create a scoped resource
*     const resource = yield* Effect.scoped(
*       Effect.acquireRelease(
*         Effect.sync(() => { output.push("Acquiring resource") }).pipe(Effect.as("resource")),
*         () => Effect.sync(() => { output.push("Releasing resource") })
*       )
*     )
*
*     return resource
*   })
* )
*
* void output.push(Effect.runSync(program))
* output // => ["Inside scoped context", "Acquiring resource", "Releasing resource", "Manual finalizer", "resource"]
* ```
*
* @stability stable
* @category resource management
* @since 3.11.0
*/
const scopedWith = scopedWith$1;
/**
* Constructs a scoped resource from an acquisition effect and a release
* finalizer.
*
* **When to use**
*
* Use to acquire a scoped resource with an explicit release finalizer.
*
* **Details**
*
* If acquisition succeeds, the release finalizer is added to the current scope
* and is guaranteed to run when that scope closes. The finalizer receives the
* `Exit` value used to close the scope.
*
* By default, acquisition is protected by an uninterruptible region. Pass
* `{ interruptible: true }` to allow the acquisition effect to be interrupted.
*
* **Example** (Acquiring and releasing a resource)
*
* ```ts import.meta.vitest
* import { Effect, Exit } from "effect"
* const output: Array<unknown> = []
*
* // Simulate a resource that needs cleanup
* interface FileHandle {
*   readonly path: string
*   readonly content: string
* }
*
* // Acquire a file handle
* const acquire = Effect.gen(function*() {
*   yield* Effect.sync(() => { output.push("Opening file") })
*   return { path: "/tmp/file.txt", content: "file content" }
* })
*
* // Release the file handle
* const release = (handle: FileHandle, exit: Exit.Exit<unknown, unknown>) =>
*   Effect.sync(() => { output.push(
*     `Closing file ${handle.path} with exit: ${
*       Exit.isSuccess(exit) ? "success" : "failure"
*     }`
*   ) })
*
* // Create a scoped resource
* const resource = Effect.acquireRelease(acquire, release)
*
* // Use the resource within a scope
* const program = Effect.scoped(
*   Effect.gen(function*() {
*     const handle = yield* resource
*     yield* Effect.sync(() => { output.push(`Using file: ${handle.path}`) })
*     return handle.content
*   })
* )
*
* void output.push(Effect.runSync(program))
* output // => ["Opening file", "Using file: /tmp/file.txt", "Closing file /tmp/file.txt with exit: success", "file content"]
* ```
*
* @see {@link acquireDisposable} for resources that implement JavaScript disposal protocols
* @see {@link acquireUseRelease} for bracketing acquire, use, and release in one effect
*
* @stability stable
* @category resource management
* @since 2.0.0
*/
const acquireRelease = acquireRelease$1;
/**
* Adds a finalizer to the current scope.
*
* **When to use**
*
* Use to register low-level cleanup in the current scope.
*
* **Details**
*
* The finalizer runs when the surrounding scope is closed and receives the
* `Exit` value used to close the scope.
*
* **Example** (Registering scope finalizers)
*
* ```ts import.meta.vitest
* import { Effect, Exit } from "effect"
* const output: Array<unknown> = []
*
* const program = Effect.scoped(
*   Effect.gen(function*() {
*     // Add a finalizer that runs when the scope closes
*     yield* Effect.addFinalizer((exit) =>
*       Effect.sync(() => { output.push(
*         Exit.isSuccess(exit)
*           ? "Cleanup: Operation completed successfully"
*           : "Cleanup: Operation failed, cleaning up resources"
*       ) })
*     )
*
*     yield* Effect.sync(() => { output.push("Performing main operation...") })
*
*     // This could succeed or fail
*     return "operation result"
*   })
* )
*
* void output.push(Effect.runSync(program))
* output // => ["Performing main operation...", "Cleanup: Operation completed successfully", "operation result"]
* ```
*
* @see {@link acquireRelease} for resource acquisition with a release finalizer
* @see {@link ensuring} for attaching a finalizer to one effect
*
* @stability stable
* @category resource management
* @since 2.0.0
*/
const addFinalizer = addFinalizer$2;
/**
* Returns an effect that, if this effect _starts_ execution, then the
* specified `finalizer` is guaranteed to be executed, whether this effect
* succeeds, fails, or is interrupted.
*
* **Details**
*
* For use cases that need access to the effect's result, see `onExit`.
*
* Finalizers offer very powerful guarantees, but they are low-level, and
* should generally not be used for releasing resources. For higher-level
* logic built on `ensuring`, see the `acquireRelease` family of methods.
*
* **Example** (Always running cleanup)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* const task = Effect.gen(function*() {
*   yield* Effect.sync(() => { output.push("Task started") })
*   yield* Effect.sync(() => { output.push("Task completed") })
*   return 42
* })
*
* // Ensure cleanup always runs, regardless of success or failure
* const program = Effect.ensuring(
*   task,
*   Effect.sync(() => { output.push("Cleanup: This always runs!") })
* )
*
* void output.push(Effect.runSync(program))
* output // => ["Task started", "Task completed", "Cleanup: This always runs!", 42]
* ```
*
* @stability stable
* @category resource management
* @since 2.0.0
*/
const ensuring = ensuring$1;
/**
* Runs the specified effect if this effect fails, providing the error to the
* effect if it exists. The provided effect will not be interrupted.
*
* **Example** (Running cleanup on failure)
*
* ```ts import.meta.vitest
* import { Cause, Data, Effect, Exit } from "effect"
* const output: Array<unknown> = []
*
* class TaskError extends Data.TaggedError("TaskError")<{ readonly message: string }> {}
*
* const error = new TaskError({ message: "Something went wrong" })
* const task = Effect.fail(error)
*
* const program = Effect.onError(
*   task,
*   (cause) => Effect.sync(() => { output.push(`Cleanup on error: ${Cause.squash(cause)}`) })
* )
*
* void output.push(Effect.runSyncExit(program))
* output // => ["Cleanup on error: TaskError: Something went wrong", Exit.fail(error)]
* ```
*
* @stability stable
* @category resource management
* @since 2.0.0
*/
const onError = onError$1;
/**
* Runs an optional finalizer with the effect's `Exit` value when the effect
* completes.
*
* **When to use**
*
* Use when you are building a low-level `Effect` operator that must inspect the
* source effect's `Exit`, may skip finalization by returning `undefined`, or
* must choose whether finalization is forced into an uninterruptible region.
*
* **Details**
*
* This low-level operator preserves the source effect's result unless the
* finalizer fails. If both the source effect and the finalizer fail, the two
* causes are merged. Prefer `onExit` for normal cleanup logic.
*
* @see {@link onExit} for ordinary exit-aware cleanup whose finalizer always returns an effect
*
* @stability stable
* @category resource management
* @since 4.0.0
*/
const onExitPrimitive = onExitPrimitive$1;
/**
* Ensures that a cleanup function runs whether this effect succeeds, fails, or
* is interrupted.
*
* **Details**
*
* If both the effect and the cleanup function fail, the two causes are merged.
*
* **Example** (Observing every exit)
*
* ```ts import.meta.vitest
* import { Effect, Exit } from "effect"
* const output: Array<unknown> = []
*
* const task = Effect.succeed(42)
*
* const program = Effect.onExit(task, (exit) =>
*   Effect.sync(() => { output.push(
*     Exit.isSuccess(exit)
*       ? `Task succeeded with: ${exit.value}`
*       : `Task failed: ${Exit.isFailure(exit) ? exit.cause : "interrupted"}`
*   ) }))
*
* void output.push(Effect.runSync(program))
* output // => ["Task succeeded with: 42", 42]
* ```
*
* @stability stable
* @category resource management
* @since 2.0.0
*/
const onExit = onExit$1;
/**
* Returns an effect that is immediately interrupted.
*
* **Example** (Creating an interrupted effect)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const program = Effect.gen(function*() {
*   return yield* Effect.interrupt
*   yield* Effect.succeed("This won't execute and is unreachable")
* })
*
* Effect.runSyncExit(program)._tag // => "Failure"
* ```
*
* @stability stable
* @category interruption
* @since 2.0.0
*/
const interrupt = interrupt$1;
/**
* Returns a new effect that disables interruption for the given effect.
*
* **Example** (Preventing interruption)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* const criticalTask = Effect.gen(function*() {
*   yield* Effect.sync(() => { output.push("Starting critical section...") })
*   yield* Effect.sync(() => { output.push("Critical section completed") })
* })
*
* const program = Effect.uninterruptible(criticalTask)
*
* Effect.runSync(program)
* output // => ["Starting critical section...", "Critical section completed"]
* ```
*
* @stability stable
* @category interruption
* @since 2.0.0
*/
const uninterruptible = uninterruptible$1;
/**
* Disables interruption and provides a restore function to restore the
* interruptible state within the effect.
*
* **Example** (Restoring interruption in protected regions)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* const program = Effect.uninterruptibleMask((restore) =>
*   Effect.gen(function*() {
*     yield* Effect.sync(() => { output.push("Uninterruptible phase...") })
*     // Restore interruptibility for this part
*     yield* restore(
*       Effect.gen(function*() {
*         yield* Effect.sync(() => { output.push("Interruptible phase...") })
*       })
*     )
*
*     yield* Effect.sync(() => { output.push("Back to uninterruptible") })
*   })
* )
*
* Effect.runSync(program)
* output // => ["Uninterruptible phase...", "Interruptible phase...", "Back to uninterruptible"]
* ```
*
* @stability stable
* @category interruption
* @since 2.0.0
*/
const uninterruptibleMask = uninterruptibleMask$1;
/**
* Repeats this effect forever (until the first error).
*
* **Example** (Repeating forever)
*
* ```ts import.meta.vitest
* import { Effect, Option } from "effect"
*
* const program = Effect.forever(Effect.never).pipe(Effect.timeoutOption(0))
* await Effect.runPromise(program) // => Option.none()
* ```
*
* @stability stable
* @category repetition
* @since 2.0.0
*/
const forever = forever$1;
/**
* Adds an annotation to the current span if available.
*
* **Example** (Annotating the current span)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const program = Effect.gen(function*() {
*   yield* Effect.annotateCurrentSpan("userId", "123")
*   yield* Effect.annotateCurrentSpan({
*     operation: "user-lookup"
*   })
*   return "success"
* })
*
* const traced = Effect.withSpan(program, "user-operation")
* Effect.runSync(traced) // => "success"
* ```
*
* @stability stable
* @category tracing
* @since 2.0.0
*/
const annotateCurrentSpan = annotateCurrentSpan$1;
/**
* Returns the currently active local tracing span.
*
* **Details**
*
* The effect fails with `NoSuchElementError` when there is no active local
* `Span`.
*
* **Example** (Reading the current span)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const program = Effect.gen(function*() {
*   const span = yield* Effect.currentSpan
*   return span.name
* })
*
* const traced = Effect.withSpan(program, "my-span")
* Effect.runSync(traced) // => "my-span"
* ```
*
* @stability stable
* @category tracing
* @since 2.0.0
*/
const currentSpan = currentSpan$1;
/**
* Create a new span for tracing, and automatically close it when the Scope
* finalizes.
*
* **Details**
*
* The span is not added to the current span stack, so no child spans will be
* created for it.
*
* **Example** (Creating a scoped standalone span)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const program = Effect.scoped(
*   Effect.gen(function*() {
*     const span = yield* Effect.makeSpanScoped("scoped-operation")
*     return span.name
*     // Span automatically closes when scope ends
*   })
* )
*
* Effect.runSync(program) // => "scoped-operation"
* ```
*
* @stability stable
* @category tracing
* @since 2.0.0
*/
const makeSpanScoped = makeSpanScoped$1;
/**
* Wraps the effect with a child span for tracing.
*
* **Example** (Wrapping an effect in a child span)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const task = Effect.succeed("result")
*
* const traced = Effect.withSpan(task, "my-task", {
*   attributes: { version: "1.0" }
* })
* Effect.runSync(traced) // => "result"
* ```
*
* @stability stable
* @category tracing
* @since 2.0.0
*/
const withSpan = withSpan$1;
/**
* Adds the provided span to the current span stack.
*
* **Example** (Setting a parent span)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const program = Effect.gen(function*() {
*   const span = yield* Effect.makeSpan("parent-span")
*   const childTask = Effect.succeed("child operation")
*   yield* Effect.withParentSpan(childTask, span)
*   return "completed"
* })
* Effect.runSync(program) // => "completed"
* ```
*
* @stability stable
* @category tracing
* @since 2.0.0
*/
const withParentSpan = withParentSpan$1;
/**
* Forks the effect in the specified scope. The fiber will be interrupted
* when the scope is closed.
*
* **Example** (Forking into a supplied scope)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const task = Effect.never
*
* const program = Effect.scoped(
*   Effect.gen(function*() {
*     const scope = yield* Effect.scope
*     const fiber = yield* Effect.forkIn(task, scope)
*     // Fiber will be interrupted when scope closes
*     return "done"
*   })
* )
*
* await Effect.runPromise(program) // => "done"
* ```
*
* @stability stable
* @category forking
* @since 2.0.0
*/
const forkIn = forkIn$1;
/**
* Forks the fiber in a `Scope`, interrupting it when the scope is closed.
*
* **Example** (Forking into the current scope)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const backgroundTask = Effect.never
*
* const program = Effect.scoped(
*   Effect.gen(function*() {
*     yield* backgroundTask.pipe(Effect.forkScoped)
*
*     // Fiber will be interrupted when scope closes
*     return "scope completed"
*   })
* )
*
* await Effect.runPromise(program) // => "scope completed"
* ```
*
* @stability stable
* @category forking
* @since 2.0.0
*/
const forkScoped = forkScoped$1;
/**
* Runs an effect in the background, returning a fiber that can
* be observed or interrupted.
*
* **When to use**
*
* Use when you need to start an effect in the background and receive a fiber.
*
* **Example** (Running an effect in the background)
*
* ```ts import.meta.vitest
* import { Effect, Fiber } from "effect"
* const output: Array<unknown> = []
*
* //      ┌─── Effect<number, never, never>
* //      ▼
* const program = Effect.sync(() => { output.push("running...") }).pipe(Effect.as("done"))
*
* //      ┌─── RuntimeFiber<number, never>
* //      ▼
* const fiber = Effect.runFork(program)
*
* void output.push(await Effect.runPromise(Fiber.join(fiber)))
* output // => ["running...", "done"]
* ```
*
* @stability stable
* @category running
* @since 2.0.0
*/
const runFork = runFork$1;
/**
* Runs an effect in the background with the provided services.
*
* **When to use**
*
* Use when an effect still requires services, you already have a `Context`, and
* you want a background fiber.
*
* **Example** (Running with services in the background)
*
* ```ts import.meta.vitest
* import { Context, Effect, Fiber } from "effect"
* const output: Array<unknown> = []
*
* interface Logger {
*   log: (message: string) => void
* }
*
* const Logger = Context.Service<Logger>("Logger")
*
* const services = Context.make(Logger, {
*   log: (message) => void output.push(message)
* })
*
* const program = Effect.gen(function*() {
*   const logger = yield* Logger
*   logger.log("Hello from service!")
*   return "done"
* })
*
* const fiber = Effect.runForkWith(services)(program)
* void output.push(await Effect.runPromise(Fiber.join(fiber)))
* output // => ["Hello from service!", "done"]
* ```
*
* @stability stable
* @category running
* @since 4.0.0
*/
const runForkWith = runForkWith$1;
/**
* Forks an effect with the provided services, registers `onExit` as a fiber observer, and returns an interruptor.
*
* **When to use**
*
* Use when embedding an effect into callback-style code with explicit services
* and a synchronous interruptor.
*
* **Details**
*
* The returned interruptor calls `fiber.interruptUnsafe`, optionally with an interruptor id.
*
* **Example** (Running with services and a callback)
*
* ```ts import.meta.vitest
* import { Context, Effect } from "effect"
* const output: Array<unknown> = []
*
* interface Logger {
*   log: (message: string) => Effect.Effect<void>
* }
*
* const Logger = Context.Service<Logger>("Logger")
*
* const services = Context.make(Logger, {
*   log: (message) => Effect.sync(() => { output.push(message) })
* })
*
* const program = Effect.gen(function*() {
*   const logger = yield* Logger
*   yield* logger.log("Started")
*   return "done"
* })
*
* await new Promise<void>((resolve) => {
*   Effect.runCallbackWith(services)(program, {
*     onExit: (exit) => {
*       void output.push(exit._tag)
*       resolve()
*     }
*   })
* })
* output // => ["Started", "Success"]
* ```
*
* @stability stable
* @category running
* @since 4.0.0
*/
const runCallbackWith = runCallbackWith$1;
/**
* Runs an effect asynchronously, registering `onExit` as a fiber observer and
* returning an interruptor.
*
* **Details**
*
* The interruptor calls `fiber.interruptUnsafe` with the optional interruptor
* id.
*
* **Example** (Running with a callback)
*
* ```ts import.meta.vitest
* import { Effect, Exit } from "effect"
* const output: Array<unknown> = []
*
* const program = Effect.gen(function*() {
*   yield* Effect.sync(() => { output.push("working") })
*   return "done"
* })
*
* await new Promise<void>((resolve) => {
*   Effect.runCallback(program, {
*     onExit: (exit) => {
*       Effect.runSync(
*         Exit.match(exit, {
*           onFailure: () => Effect.sync(() => { output.push("failed") }),
*           onSuccess: (value) => Effect.sync(() => { output.push(`success: ${value}`) })
*         })
*       )
*       resolve()
*     }
*   })
* })
*
* output // => ["working", "success: done"]
* ```
*
* @stability stable
* @category running
* @since 2.0.0
*/
const runCallback = runCallback$1;
/**
* Executes an effect and returns the result as a `Promise`.
*
* **When to use**
*
* Use when you need to execute an effect and work with the
* result using `Promise` syntax, typically for compatibility with other
* promise-based code.
*
* If the effect succeeds, the promise will resolve with the result. If the
* effect fails, the promise will reject with an error.
*
* **Example** (Running a successful effect as a Promise)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* await Effect.runPromise(Effect.succeed(1)) // => 1
* ```
*
* **Example** (Running effects as promises)
*
* ```ts import.meta.vitest
* //Example: Handling a Failing Effect as a Rejected Promise
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* await Effect.runPromise(Effect.fail("my error")).catch(() => {
*   void output.push("rejected")
* })
* output // => ["rejected"]
* ```
*
* @see {@link runPromiseExit} for a version that returns an `Exit` type instead of rejecting.
* @stability stable
* @category running
* @since 2.0.0
*/
const runPromise = runPromise$1;
/**
* Executes an effect as a Promise with the provided services.
*
* **When to use**
*
* Use when you already have a `Context` and need Promise interop that rejects on
* effect failure.
*
* **Example** (Running with services as a promise)
*
* ```ts import.meta.vitest
* import { Context, Effect } from "effect"
*
* interface Config {
*   apiUrl: string
* }
*
* const Config = Context.Service<Config>("Config")
*
* const context = Context.make(Config, {
*   apiUrl: "https://api.example.com"
* })
*
* const program = Effect.gen(function*() {
*   const config = yield* Config
*   return `Connecting to ${config.apiUrl}`
* })
*
* await Effect.runPromiseWith(context)(program) // => "Connecting to https://api.example.com"
* ```
*
* @stability stable
* @category running
* @since 4.0.0
*/
const runPromiseWith = runPromiseWith$1;
/**
* Runs an effect and returns a `Promise` that resolves to an `Exit`, which
* represents the outcome (success or failure) of the effect.
*
* **When to use**
*
* Use when you need to determine if an effect succeeded
* or failed, including any defects, and you want to work with a `Promise`.
*
* **Details**
*
* The `Exit` type represents the result of the effect. Successful effects are
* wrapped in `Success`, and failed effects are wrapped in `Failure` with a
* `Cause`.
*
* **Example** (Observing promise results as Exit)
*
* ```ts import.meta.vitest
* import { Effect, Exit } from "effect"
*
* // Execute a successful effect and get the Exit result as a Promise
* await Effect.runPromiseExit(Effect.succeed(1)) // => Exit.succeed(1)
*
* // Execute a failing effect and get the Exit result as a Promise
* await Effect.runPromiseExit(Effect.fail("my error")) // => Exit.fail("my error")
* ```
*
* @see {@link runPromise} for a version that rejects on failure.
*
* @stability stable
* @category running
* @since 2.0.0
*/
const runPromiseExit = runPromiseExit$1;
/**
* Runs an effect and returns a Promise of Exit with provided services.
*
* **When to use**
*
* Use when you already have a `Context` and need Promise interop that preserves
* success and failure as an `Exit`.
*
* **Example** (Running with services as an Exit promise)
*
* ```ts import.meta.vitest
* import { Context, Effect, Exit } from "effect"
* const output: Array<unknown> = []
*
* interface Database {
*   query: (sql: string) => string
* }
*
* const Database = Context.Service<Database>("Database")
*
* const services = Context.make(Database, {
*   query: (sql) => `Result for: ${sql}`
* })
*
* const program = Effect.gen(function*() {
*   const db = yield* Database
*   return db.query("SELECT * FROM users")
* })
*
* const exit = await Effect.runPromiseExitWith(services)(program)
* if (Exit.isSuccess(exit)) {
*   void output.push(`Success: ${exit.value}`)
* }
* output // => ["Success: Result for: SELECT * FROM users"]
* ```
*
* @stability stable
* @category running
* @since 4.0.0
*/
const runPromiseExitWith = runPromiseExitWith$1;
/**
* Executes an effect synchronously and returns its success value.
*
* **When to use**
*
* Use when you need to execute an effect that is guaranteed to complete
* synchronously.
*
* **Details**
*
* If the effect fails, dies, is interrupted, or performs asynchronous work,
* `runSync` throws a `FiberFailure` instead of returning a value. Use
* `runSyncExit` when you want the failure captured as an `Exit`.
*
* **Example** (Running a synchronous effect)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* const program = Effect.sync(() => {
*   void output.push("Hello, World!")
*   return 1
* })
*
* const result = Effect.runSync(program)
* void output.push(result)
* output // => ["Hello, World!", 1]
* ```
*
* **Example** (Throwing for failed or async effects)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* try {
*   // Attempt to run an effect that fails
*   Effect.runSync(Effect.fail("my error"))
* } catch (e) {
*   void output.push("failed effect")
* }
* try {
*   // Attempt to run an effect that involves async work
*   Effect.runSync(Effect.promise(() => Promise.resolve(1)))
* } catch (e) {
*   void output.push("async effect")
* }
* output // => ["failed effect", "async effect"]
* ```
*
* @see {@link runSyncExit} for a version that returns an `Exit` type instead of
* throwing an error.
* @stability stable
* @category running
* @since 2.0.0
*/
const runSync$1 = runSync$2;
/**
* Executes an effect synchronously with provided services.
*
* **When to use**
*
* Use when you already have a `Context`, the effect is known to complete
* synchronously, and failures should throw.
*
* **Example** (Running synchronously with services)
*
* ```ts import.meta.vitest
* import { Context, Effect } from "effect"
*
* interface MathService {
*   add: (a: number, b: number) => number
* }
*
* const MathService = Context.Service<MathService>("MathService")
*
* const context = Context.make(MathService, {
*   add: (a, b) => a + b
* })
*
* const program = Effect.gen(function*() {
*   const math = yield* MathService
*   return math.add(2, 3)
* })
*
* const result = Effect.runSyncWith(context)(program)
* result // => 5
* ```
*
* @stability stable
* @category running
* @since 4.0.0
*/
const runSyncWith = runSyncWith$1;
/**
* Runs an effect synchronously and captures the outcome safely as an `Exit` type, which
* represents the outcome (success or failure) of the effect.
*
* **When to use**
*
* Use to find out whether an effect succeeded or failed,
* including any defects, without dealing with asynchronous operations.
*
* **Details**
*
* The `Exit` type represents the result of the effect. Successful effects are
* wrapped in `Success`, and failed effects are wrapped in `Failure` with a
* `Cause`.
*
* If the effect contains asynchronous operations, `runSyncExit` will
* return an `Failure` with a `Die` cause, indicating that the effect cannot be
* resolved synchronously.
*
* **Example** (Observing synchronous results as Exit)
*
* ```ts import.meta.vitest
* import { Effect, Exit } from "effect"
*
* Effect.runSyncExit(Effect.succeed(1)) // => Exit.succeed(1)
*
* Effect.runSyncExit(Effect.fail("my error")) // => Exit.fail("my error")
* ```
*
* **Example** (Capturing async work as a Die cause)
*
* ```ts import.meta.vitest
* import { Cause, Effect, Exit } from "effect"
*
* const exit = Effect.runSyncExit(Effect.promise(() => Promise.resolve(1)))
* const isAsyncDie = Exit.hasDies(exit) && exit.cause.reasons.some(
*   (reason) => Cause.isDieReason(reason) && Cause.isAsyncFiberError(reason.defect)
* )
*
* isAsyncDie // => true
* ```
*
* @see {@link runSync} for a version that throws on failure.
*
* @stability stable
* @category running
* @since 2.0.0
*/
const runSyncExit = runSyncExit$1;
/**
* Runs an effect synchronously with provided services, returning an Exit result safely.
*
* **When to use**
*
* Use when you already have a `Context` and need a synchronous `Exit` instead of
* throwing on failure.
*
* **Example** (Running synchronously with services as Exit)
*
* ```ts import.meta.vitest
* import { Context, Effect, Exit } from "effect"
* const output: Array<unknown> = []
*
* // Define a logger service
* const Logger = Context.Service<{
*   log: (msg: string) => void
* }>("Logger")
*
* const program = Effect.gen(function*() {
*   const logger = yield* Effect.service(Logger)
*   logger.log("Computing result...")
*   return 42
* })
*
* // Prepare context
* const context = Context.make(Logger, {
*   log: (msg) => void output.push(`[LOG] ${msg}`)
* })
*
* const exit = Effect.runSyncExitWith(context)(program)
*
* if (Exit.isSuccess(exit)) {
*   void output.push(`Success: ${exit.value}`)
* } else {
*   void output.push(`Failure: ${exit.cause}`)
* }
* output // => ["[LOG] Computing result...", "Success: 42"]
* ```
*
* @stability stable
* @category running
* @since 4.0.0
*/
const runSyncExitWith = runSyncExitWith$1;
/**
* Creates an Effect-returning function without tracing.
*
* **When to use**
*
* Use when you are defining a reusable Effect function whose implementation
* would otherwise be a normal function returning {@link gen}, especially when
* tracing spans or stack-frame capture are not needed.
*
* **Details**
*
* Compared to a plain function that returns {@link gen}, `Effect.fnUntraced`
* reuses the generator body instead of allocating a fresh generator closure
* around the arguments on every call. It does not record an Effect stack-frame
* boundary and does not create tracing spans. Use {@link fn} when you need
* those stack frames or spans. Additional arguments after the generator body
* act like `pipe` transforms: each transform receives the previous result and
* the original function arguments. Annotate the generator return type with
* `Effect.fn.Return<A, E, R>` when the produced `Effect` type needs to be
* stated explicitly.
*
* **Example** (Defining untraced effect functions)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const f = Effect.fnUntraced(function*(
*   value: string
* ) {
*   return yield* Effect.succeed(value.length)
* })
*
* //      ┌─── Effect.Effect<number>
* //      ▼
* const program = f("hello")
* Effect.runSync(program) // => 5
* ```
*
* **Example** (Transforming the returned Effect)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const f = Effect.fnUntraced(
*   function*(value: string) {
*     return yield* Effect.succeed(value.length)
*   },
*   (effect, value) =>
*     effect.pipe(Effect.map((length) => `${value}: ${length}`))
* )
*
* //      ┌─── Effect.Effect<string>
* //      ▼
* const program = f("hello")
* Effect.runSync(program) // => "hello: 5"
* ```
*
* **Example** (Annotating an untraced non-parametric function)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const f = Effect.fnUntraced(function*(
*   value: string
* ): Effect.fn.Return<number> {
*   return yield* Effect.succeed(value.length)
* })
*
* //      ┌─── Effect.Effect<number>
* //      ▼
* const program = f("hello")
* Effect.runSync(program) // => 5
* ```
*
* **Example** (Annotating an untraced parametric function)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const f = Effect.fnUntraced(function*<A>(
*   value: A
* ): Effect.fn.Return<A> {
*   return yield* Effect.succeed(value)
* })
*
* //      ┌─── Effect.Effect<string>
* //      ▼
* const program = f("hello")
* Effect.runSync(program) // => "hello"
* ```
*
* @stability stable
* @category constructors
* @since 3.12.0
*/
const fnUntraced = fnUntraced$1;
/**
* Creates a reusable traced function from an Effect body.
*
* **When to use**
*
* Use when you are defining a reusable Effect function whose implementation
* would otherwise be a normal function returning {@link gen}, and you want
* tracing spans or stack-frame capture.
*
* **Details**
*
* Compared to a plain function that returns {@link gen}, `Effect.fn` reuses the
* generator body instead of allocating a fresh generator closure around the
* arguments on every call. Call `Effect.fn(body, ...)` for a generic
* stack-frame boundary without creating a span. Call
* `Effect.fn("operationName", options?)(body, ...)` when that boundary should
* have a readable operation name and the returned `Effect` should create a
* tracing span when run. {@link SpanOptionsNoTrace} configures span metadata
* such as attributes, links, parent or root selection, kind, sampling, and log
* level. Additional arguments after the generator body act like `pipe`
* transforms: each transform receives the previous result and the original
* function arguments. When those transforms return an `Effect`, the returned
* effect includes stack-frame metadata and, for the named form, a tracing span.
* Generator bodies may declare a `this` parameter; pass `{ self }` before the
* body to bind `this` when the function is created.
*
* **Example** (Defining traced effect functions)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const f = Effect.fn("calculateLength")(function*(value: string) {
*   return yield* Effect.succeed(value.length)
* })
*
* //      ┌─── Effect.Effect<number>
* //      ▼
* const program = f("hello")
* Effect.runSync(program) // => 5
* ```
*
* **Example** (Transforming the returned Effect)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const f = Effect.fn("formatLength")(
*   function*(value: string) {
*     return yield* Effect.succeed(value.length)
*   },
*   (effect, value) =>
*     effect.pipe(Effect.map((length) => `${value}: ${length}`))
* )
*
* //      ┌─── Effect.Effect<string>
* //      ▼
* const program = f("hello")
* Effect.runSync(program) // => "hello: 5"
* ```
*
* **Example** (Binding this)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* class Counter {
*   count = 0
*
*   increment = Effect.fn("Counter.increment")(
*     { self: this },
*     function*(this: Counter, by: number) {
*       this.count += by
*       return yield* Effect.succeed(this.count)
*     }
*   )
* }
*
* const counter = new Counter()
*
* //      ┌─── Effect.Effect<number>
* //      ▼
* const program = counter.increment(1)
* Effect.runSync(program) // => 1
* ```
*
* **Example** (Annotating a traced non-parametric function)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const f = Effect.fn("calculateLength")(function*(
*   value: string
* ): Effect.fn.Return<number> {
*   return yield* Effect.succeed(value.length)
* })
*
* //      ┌─── Effect.Effect<number>
* //      ▼
* const program = f("hello")
* Effect.runSync(program) // => 5
* ```
*
* **Example** (Annotating a traced parametric function)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const f = Effect.fn("succeed")(function*<A>(
*   value: A
* ): Effect.fn.Return<A> {
*   return yield* Effect.succeed(value)
* })
*
* //      ┌─── Effect.Effect<string>
* //      ▼
* const program = f("hello")
* Effect.runSync(program) // => "hello"
* ```
*
* @stability stable
* @category constructors
* @since 3.11.0
*/
const fn = fn$1;
/**
* Retrieves the `Clock` service from the context and provides it to the
* specified effectful function.
*
* **Example** (Accessing the Clock service)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const program = Effect.clockWith((clock) =>
*   clock.currentTimeMillis.pipe(
*     Effect.map(() => "Clock is available")
*   )
* )
*
* Effect.runSync(program) // => "Clock is available"
* ```
*
* @stability stable
* @category accessors
* @since 2.0.0
*/
const clockWith = clockWith$1;
/**
* Logs one or more messages at the WARNING level.
*
* **Example** (Logging warnings)
*
* ```ts import.meta.vitest
* import { Effect, Logger } from "effect"
* const output: Array<unknown> = []
*
* const program = Effect.gen(function*() {
*   yield* Effect.logWarning("API rate limit approaching")
* })
*
* const logger = Logger.make<unknown, void>(({ logLevel, message }) => {
*   void output.push(`${logLevel}: ${Array.isArray(message) ? message.map(String).join(" ") : String(message)}`)
* })
* Effect.runSync(Effect.provide(program, Logger.layer([logger])))
* output // => ["Warn: API rate limit approaching"]
* ```
*
* @stability stable
* @category logging
* @since 2.0.0
*/
const logWarning = /*#__PURE__*/ logWithLevel("Warn");
/**
* Converts an error-first callback API into a function that returns an
* `Effect`.
*
* **Details**
*
* The original function is called with the supplied arguments plus a final
* callback. A non-null callback error fails the returned effect, while a
* successful callback value becomes the effect success. Use `onError` to map
* callback errors and `onSyncError` to turn synchronous throws into typed
* failures; otherwise synchronous throws become defects.
*
* **Example** (Converting callbacks to effects)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const uppercase = (
*   input: string,
*   callback: (error: Error | null, value?: string) => void
* ) => queueMicrotask(() => callback(null, input.toUpperCase()))
*
* const effectfulUppercase = Effect.effectify(uppercase)
* const program = effectfulUppercase("hello")
*
* await Effect.runPromise(program) // => "HELLO"
* ```
*
* **Example** (Mapping callback errors to typed failures)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const fail = (
*   input: string,
*   callback: (error: Error | null, value?: string) => void
* ) => queueMicrotask(() => callback(new Error("unavailable")))
*
* const effectfulFail = Effect.effectify(
*   fail,
*   (error, args) => new Error(`Failed to process ${args[0]}: ${error.message}`)
* )
*
* const program = Effect.flip(effectfulFail("hello"))
*
* const error = await Effect.runPromise(program)
* error.message // => "Failed to process hello: unavailable"
* ```
*
* @stability stable
* @category converting
* @since 4.0.0
*/
const effectify = (fn, onError, onSyncError) => (...args) => callback$1((resume) => {
	try {
		fn(...args, (err, result) => {
			if (err) resume(onError ? suspend$2(() => fail$2(onError(err, args))) : fail$2(err));
			else resume(succeed$1(result));
		});
	} catch (err) {
		resume(onSyncError ? fail$2(onSyncError(err, args)) : die(err));
	}
});
/**
* Applies `map` eagerly when an effect is already resolved.
*
* **When to use**
*
* Use when an already-resolved effect should apply a success transformation
* immediately while pending effects still use regular mapping.
*
* **Details**
*
* Success effects apply the mapping function immediately. Failure effects pass
* through unchanged, and pending effects fall back to regular `map` behavior.
*
* **Example** (Mapping already completed effects)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* // For resolved effects, the mapping is applied immediately
* const resolved = Effect.succeed(5)
* const mapped = Effect.mapEager(resolved, (n) => n * 2) // Applied eagerly
*
* // For pending effects, behaves like regular map
* const pending = Effect.delay(Effect.succeed(5), 0)
* const mappedPending = Effect.mapEager(pending, (n) => n * 2) // Uses regular map
*
* await Effect.runPromise(Effect.all([mapped, mappedPending])) // => [10, 10]
* ```
*
* @stability stable
* @category mapping
* @since 4.0.0
*/
const mapEager = mapEager$1;
/**
* Applies `flatMap` eagerly when an effect is already resolved.
*
* **When to use**
*
* Use when an already-resolved successful effect should bind immediately to the
* next effect while pending effects still use regular flat mapping.
*
* **Details**
*
* Success effects apply the flatMap function immediately. Failure effects pass
* through unchanged, and pending effects fall back to regular `flatMap`
* behavior.
*
* **Example** (Flat mapping eagerly when possible)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* // For resolved effects, the flatMap is applied immediately
* const resolved = Effect.succeed(5)
* const flatMapped = Effect.flatMapEager(resolved, (n) => Effect.succeed(n * 2)) // Applied eagerly
*
* // For pending effects, behaves like regular flatMap
* const pending = Effect.delay(Effect.succeed(5), 0)
* const flatMappedPending = Effect.flatMapEager(
*   pending,
*   (n) => Effect.succeed(n * 2)
* ) // Uses regular flatMap
*
* await Effect.runPromise(Effect.all([flatMapped, flatMappedPending])) // => [10, 10]
* ```
*
* @stability stable
* @category sequencing
* @since 4.0.0
*/
const flatMapEager = flatMapEager$1;
/**
* Applies `catch` eagerly when an effect is already resolved.
*
* **When to use**
*
* Use when an already-resolved failed effect should recover immediately while
* pending effects still use regular error recovery.
*
* **Details**
*
* Success effects pass through unchanged because there is no error to catch.
* Failure effects apply the catch function immediately, and pending effects
* fall back to regular `catch` behavior.
*
* **Example** (Catching failures eagerly when possible)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
* const output: Array<unknown> = []
*
* // For resolved failure effects, the catch function is applied immediately
* const failed = Effect.fail("original error")
* const recovered = Effect.catchEager(
*   failed,
*   (err: string) => Effect.succeed(`recovered from: ${err}`)
* ) // Applied eagerly
*
* // For success effects, returns success as-is
* const success = Effect.succeed(42)
* const unchanged = Effect.catchEager(
*   success,
*   (err: string) => Effect.succeed(`recovered from: ${err}`)
* ) // Returns success as-is
*
* // For pending effects, behaves like regular catch
* const pending = Effect.delay(Effect.fail("error"), 0)
* const recoveredPending = Effect.catchEager(
*   pending,
*   (err: string) => Effect.succeed(`recovered from: ${err}`)
* ) // Uses regular catch
*
* void output.push(await Effect.runPromise(Effect.all([
*   recovered,
*   unchanged,
*   recoveredPending
* ])))
* output // => [['recovered from: original error', 42, 'recovered from: error']]
* ```
*
* @stability stable
* @category error handling
* @since 4.0.0
*/
const catchEager = catchEager$1;
/**
* Creates untraced function effects with eager evaluation optimization.
*
* **Details**
*
* Executes generator functions eagerly when all yielded effects are synchronous,
* stopping at the first async effect and deferring to normal execution.
*
* **Example** (Defining eager untraced effect functions)
*
* ```ts import.meta.vitest
* import { Effect } from "effect"
*
* const computation = Effect.fnUntracedEager(function*() {
*   yield* Effect.succeed(1)
*   yield* Effect.succeed(2)
*   return "computed eagerly"
* })
*
* const effect = computation() // Executed immediately if all effects are sync
* Effect.runSync(effect) // => "computed eagerly"
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const fnUntracedEager = fnUntracedEager$1;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/BigDecimal.js
/**
* Decimal numbers and arithmetic for cases where JavaScript `number` rounding
* is not precise enough. A `BigDecimal` stores digits as a `bigint` plus a
* decimal scale, which lets the module parse, compare, add, subtract, multiply,
* divide, round, and format decimal values such as money, quantities, and
* measurements.
*
* @stability stable
* @since 2.0.0
*/
const TypeId$25 = "~effect/BigDecimal";
const BigDecimalProto = {
	[TypeId$25]: TypeId$25,
	[symbol$1]() {
		const normalized = normalize(this);
		return combine(string$1(String(normalized.value)), number$1(normalized.scale));
	},
	[symbol](that) {
		return isBigDecimal(that) && compare(this, that) === 0;
	},
	toString() {
		return `BigDecimal(${format(this)})`;
	},
	toJSON() {
		return {
			_id: "BigDecimal",
			value: String(this.value),
			scale: this.scale
		};
	},
	[NodeInspectSymbol]() {
		return this.toJSON();
	},
	pipe() {
		return pipeArguments(this, arguments);
	}
};
/**
* Checks whether a given value is a `BigDecimal`.
*
* **When to use**
*
* Use to validate unknown input and narrow it to `BigDecimal`.
*
* **Example** (Checking BigDecimal values)
*
* ```ts import.meta.vitest
* import { BigDecimal } from "effect"
*
* const decimal = BigDecimal.fromNumber(123.45)
* BigDecimal.isBigDecimal(decimal) // => false
* BigDecimal.isBigDecimal(BigDecimal.fromStringUnsafe("123.45")) // => true
* BigDecimal.isBigDecimal(123.45) // => false
* BigDecimal.isBigDecimal("123.45") // => false
* ```
*
* @stability stable
* @category guards
* @since 2.0.0
*/
const isBigDecimal = (u) => hasProperty(u, TypeId$25);
/**
* Creates a `BigDecimal` from a `bigint` value and a safe integer scale.
*
* **When to use**
*
* Use to construct a decimal directly from its unscaled integer value and
* decimal scale.
*
* **Gotchas**
*
* Throws a `RangeError` if `scale` is not a safe integer.
*
* **Example** (Creating decimals from bigint and scale)
*
* ```ts import.meta.vitest
* import { BigDecimal } from "effect"
*
* // Create 123.45 (12345 with scale 2)
* const decimal = BigDecimal.make(12345n, 2)
* decimal // => BigDecimal.fromStringUnsafe("123.45")
*
* // Create 42 (42 with scale 0)
* const integer = BigDecimal.make(42n, 0)
* integer // => BigDecimal.fromBigInt(42n)
* ```
*
* @see {@link fromBigInt} for constructing an integer decimal from a `bigint`
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const make$22 = (value, scale) => {
	if (!Number.isSafeInteger(scale)) throw new RangeError(`Scale must be a safe integer, got ${scale}`);
	const o = Object.create(BigDecimalProto);
	o.value = value;
	o.scale = scale;
	return o;
};
const makeNormalized = (value, scale) => {
	const o = make$22(value, scale);
	o.normalized = o;
	return o;
};
const bigint0$1 = /*#__PURE__*/ BigInt(0);
const bigint1$1 = /*#__PURE__*/ BigInt(1);
const bigint10 = /*#__PURE__*/ BigInt(10);
const zero = /*#__PURE__*/ makeNormalized(bigint0$1, 0);
/**
* Normalizes a given `BigDecimal` by removing trailing zeros.
*
* **When to use**
*
* Use to canonicalize decimals that have equivalent values but different
* internal scales.
*
* **Example** (Normalizing trailing zeros)
*
* ```ts import.meta.vitest
* import { BigDecimal } from "effect"
*
* const decimal = BigDecimal.normalize(BigDecimal.fromStringUnsafe("123.00000"))
* const decimalStorage = [decimal.value, decimal.scale] // => [123n, 0]
*
* const largeDecimal = BigDecimal.normalize(BigDecimal.fromStringUnsafe("12300000"))
* const largeDecimalStorage = [largeDecimal.value, largeDecimal.scale] // => [123n, -5]
* ```
*
* @see {@link format} for rendering normalized decimals as strings
*
* @stability stable
* @category scaling
* @since 2.0.0
*/
const normalize = (self) => {
	if (self.normalized === void 0) {
		if (self.value === bigint0$1) self.normalized = zero;
		else {
			const digits = `${self.value}`;
			let end = digits.length;
			while (digits[end - 1] === "0") end--;
			self.normalized = makeNormalized(BigInt(digits.slice(0, end)), self.scale - (digits.length - end));
		}
	}
	return self.normalized;
};
const MAX_COMPARISON_SCALE_ALIGNMENT = 100;
const comparisonPowersOfTen = [bigint1$1];
const compareBigInt = (self, that) => self === that ? 0 : self < that ? -1 : 1;
const compareMagnitude = (self, that) => {
	const selfDigits = `${self.value < bigint0$1 ? -self.value : self.value}`;
	const thatDigits = `${that.value < bigint0$1 ? -that.value : that.value}`;
	const exponentDifference = BigInt(selfDigits.length - thatDigits.length) - BigInt(self.scale) + BigInt(that.scale);
	if (exponentDifference !== bigint0$1) return exponentDifference < bigint0$1 ? -1 : 1;
	const length = Math.max(selfDigits.length, thatDigits.length);
	return String$5(selfDigits.padEnd(length, "0"), thatDigits.padEnd(length, "0"));
};
const compare = (self, that) => {
	if (self.scale === that.scale) return compareBigInt(self.value, that.value);
	const selfSign = sign(self);
	const thatSign = sign(that);
	if (selfSign !== thatSign) return selfSign < thatSign ? -1 : 1;
	if (selfSign === 0) return 0;
	const scaleDifference = self.scale - that.scale;
	const absoluteScaleDifference = Math.abs(scaleDifference);
	if (absoluteScaleDifference > MAX_COMPARISON_SCALE_ALIGNMENT) return selfSign === -1 ? compareMagnitude(that, self) : compareMagnitude(self, that);
	const powerOfTen = comparisonPowersOfTen[absoluteScaleDifference] ??= bigint10 ** BigInt(absoluteScaleDifference);
	return scaleDifference > 0 ? compareBigInt(self.value, that.value * powerOfTen) : compareBigInt(self.value * powerOfTen, that.value);
};
/**
* Determines the sign of a given `BigDecimal`.
*
* **When to use**
*
* Use to classify a `BigDecimal` as negative, zero, or positive.
*
* **Example** (Reading decimal signs)
*
* ```ts import.meta.vitest
* import { BigDecimal } from "effect"
*
* BigDecimal.sign(BigDecimal.fromStringUnsafe("-5")) // => -1
* BigDecimal.sign(BigDecimal.fromStringUnsafe("0")) // => 0
* BigDecimal.sign(BigDecimal.fromStringUnsafe("5")) // => 1
* ```
*
* @stability stable
* @category math
* @since 2.0.0
*/
const sign = (n) => n.value === bigint0$1 ? 0 : n.value < bigint0$1 ? -1 : 1;
/**
* Formats a `BigDecimal` as a string.
*
* **When to use**
*
* Use to render a `BigDecimal` as plain decimal text when possible.
*
* **Details**
*
* The value is normalized before formatting. Scientific notation is used when
* the absolute value of the normalized scale is at least `16`; otherwise plain
* decimal notation is used.
*
* **Example** (Formatting decimals)
*
* ```ts import.meta.vitest
* import { BigDecimal } from "effect"
*
* BigDecimal.format(BigDecimal.fromStringUnsafe("-5")) // => "-5"
* BigDecimal.format(BigDecimal.fromStringUnsafe("123.456")) // => "123.456"
* BigDecimal.format(BigDecimal.fromStringUnsafe("-0.00000123")) // => "-0.00000123"
* ```
*
* @see {@link toExponential} for always rendering scientific notation
*
* @stability stable
* @category converting
* @since 2.0.0
*/
const format = (n) => {
	const normalized = normalize(n);
	if (Math.abs(normalized.scale) >= 16) return toExponential(normalized);
	const negative = normalized.value < bigint0$1;
	const absolute = `${negative ? -normalized.value : normalized.value}`;
	const digits = normalized.scale > 0 ? absolute.padStart(normalized.scale + 1, "0") : absolute.padEnd(absolute.length - normalized.scale, "0");
	const point = digits.length - normalized.scale;
	const complete = normalized.scale > 0 ? `${digits.slice(0, point)}.${digits.slice(point)}` : digits;
	return negative ? `-${complete}` : complete;
};
/**
* Formats a given `BigDecimal` as a `string` in scientific notation.
*
* **When to use**
*
* Use to render a `BigDecimal` in scientific notation.
*
* **Example** (Formatting decimals exponentially)
*
* ```ts import.meta.vitest
* import { BigDecimal } from "effect"
*
* BigDecimal.toExponential(BigDecimal.make(123456n, -5)) // => "1.23456e+10"
* ```
*
* @see {@link format} for plain decimal formatting when possible
*
* @stability stable
* @category converting
* @since 3.11.0
*/
const toExponential = (n) => {
	if (isZero(n)) return "0e+0";
	const normalized = normalize(n);
	const digits = `${normalized.value}`;
	const point = normalized.value < bigint0$1 ? 2 : 1;
	const head = digits.slice(0, point);
	const tail = digits.slice(point);
	const exp = tail.length - normalized.scale;
	return `${head}${tail === "" ? "" : `.${tail}`}e${exp >= 0 ? "+" : ""}${exp}`;
};
/**
* Checks whether a given `BigDecimal` is `0`.
*
* **When to use**
*
* Use to test whether a `BigDecimal` is exactly zero.
*
* **Example** (Checking zero decimals)
*
* ```ts import.meta.vitest
* import { BigDecimal } from "effect"
*
* BigDecimal.isZero(BigDecimal.fromStringUnsafe("0")) // => true
* BigDecimal.isZero(BigDecimal.fromStringUnsafe("1")) // => false
* ```
*
* @stability stable
* @category predicates
* @since 2.0.0
*/
const isZero = (n) => n.value === bigint0$1;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/BigInt.js
/**
* Exposes the global bigint constructor for JavaScript bigint coercion.
*
* **When to use**
*
* Use to access native JavaScript bigint constructor coercion from the Effect
* module namespace.
*
* **Gotchas**
*
* This follows native `BigInt` coercion rules. It throws for invalid strings or
* non-integral numbers, and whitespace-only strings coerce to `0n`.
*
* @see {@link fromString} for parsing strings into an `Option`
* @see {@link fromNumber} for converting safe integers into an `Option`
*
* **Example** (Constructing bigints)
*
* ```ts import.meta.vitest
* import { BigInt } from "effect"
*
* BigInt.BigInt(123) // => 123n
* BigInt.BigInt("456") // => 456n
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const BigInt$4 = globalThis.BigInt;
/**
* Converts a `bigint` to a `number` safely.
*
* **When to use**
*
* Use to convert a `bigint` to a JavaScript number only when it is a safe
* integer.
*
* **Details**
*
* If the `bigint` is outside the safe integer range for JavaScript (`Number.MAX_SAFE_INTEGER`
* and `Number.MIN_SAFE_INTEGER`), it returns `Option.none()`.
*
* **Example** (Converting bigints to numbers)
*
* ```ts import.meta.vitest
* import { BigInt as BI, Option } from "effect"
*
* BI.toNumber(42n) // => Option.some(42)
* BI.toNumber(9007199254740992n) // => Option.none()
* BI.toNumber(-9007199254740992n) // => Option.none()
* ```
*
* @see {@link fromNumber} for converting a safe integer number to `bigint`
*
* @stability stable
* @category converting
* @since 2.0.0
*/
const toNumber = (b) => {
	if (b > BigInt$4(Number.MAX_SAFE_INTEGER) || b < BigInt$4(Number.MIN_SAFE_INTEGER)) return none();
	return some(Number(b));
};
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/ByteSize.js
const bigint0 = /*#__PURE__*/ BigInt(0);
const bigint1 = /*#__PURE__*/ BigInt(1);
const decimalBase = /*#__PURE__*/ BigInt(1e3);
const binaryBase = /*#__PURE__*/ BigInt(1024);
const decimalUnits = [
	{
		symbol: "B",
		factor: bigint1,
		names: [
			"B",
			"byte",
			"bytes"
		]
	},
	{
		symbol: "kB",
		factor: decimalBase,
		names: [
			"kB",
			"kilobyte",
			"kilobytes"
		]
	},
	{
		symbol: "MB",
		factor: decimalBase ** /*#__PURE__*/ BigInt(2),
		names: [
			"MB",
			"megabyte",
			"megabytes"
		]
	},
	{
		symbol: "GB",
		factor: decimalBase ** /*#__PURE__*/ BigInt(3),
		names: [
			"GB",
			"gigabyte",
			"gigabytes"
		]
	},
	{
		symbol: "TB",
		factor: decimalBase ** /*#__PURE__*/ BigInt(4),
		names: [
			"TB",
			"terabyte",
			"terabytes"
		]
	},
	{
		symbol: "PB",
		factor: decimalBase ** /*#__PURE__*/ BigInt(5),
		names: [
			"PB",
			"petabyte",
			"petabytes"
		]
	},
	{
		symbol: "EB",
		factor: decimalBase ** /*#__PURE__*/ BigInt(6),
		names: [
			"EB",
			"exabyte",
			"exabytes"
		]
	},
	{
		symbol: "ZB",
		factor: decimalBase ** /*#__PURE__*/ BigInt(7),
		names: [
			"ZB",
			"zettabyte",
			"zettabytes"
		]
	},
	{
		symbol: "YB",
		factor: decimalBase ** /*#__PURE__*/ BigInt(8),
		names: [
			"YB",
			"yottabyte",
			"yottabytes"
		]
	},
	{
		symbol: "RB",
		factor: decimalBase ** /*#__PURE__*/ BigInt(9),
		names: [
			"RB",
			"ronnabyte",
			"ronnabytes"
		]
	},
	{
		symbol: "QB",
		factor: decimalBase ** /*#__PURE__*/ BigInt(10),
		names: [
			"QB",
			"quettabyte",
			"quettabytes"
		]
	}
];
const binaryUnits = [
	decimalUnits[0],
	{
		symbol: "KiB",
		factor: binaryBase,
		names: [
			"KiB",
			"kibibyte",
			"kibibytes"
		]
	},
	{
		symbol: "MiB",
		factor: binaryBase ** /*#__PURE__*/ BigInt(2),
		names: [
			"MiB",
			"mebibyte",
			"mebibytes"
		]
	},
	{
		symbol: "GiB",
		factor: binaryBase ** /*#__PURE__*/ BigInt(3),
		names: [
			"GiB",
			"gibibyte",
			"gibibytes"
		]
	},
	{
		symbol: "TiB",
		factor: binaryBase ** /*#__PURE__*/ BigInt(4),
		names: [
			"TiB",
			"tebibyte",
			"tebibytes"
		]
	},
	{
		symbol: "PiB",
		factor: binaryBase ** /*#__PURE__*/ BigInt(5),
		names: [
			"PiB",
			"pebibyte",
			"pebibytes"
		]
	},
	{
		symbol: "EiB",
		factor: binaryBase ** /*#__PURE__*/ BigInt(6),
		names: [
			"EiB",
			"exbibyte",
			"exbibytes"
		]
	},
	{
		symbol: "ZiB",
		factor: binaryBase ** /*#__PURE__*/ BigInt(7),
		names: [
			"ZiB",
			"zebibyte",
			"zebibytes"
		]
	},
	{
		symbol: "YiB",
		factor: binaryBase ** /*#__PURE__*/ BigInt(8),
		names: [
			"YiB",
			"yobibyte",
			"yobibytes"
		]
	}
];
const allUnits = [...decimalUnits, .../*#__PURE__*/ binaryUnits.slice(1)];
const unitsByName = /*#__PURE__*/ new Map(/*#__PURE__*/ allUnits.flatMap((unit) => unit.names.map((name) => [name, unit])));
const make$21 = (value) => value;
const invalid$2 = (message) => {
	throw new Error(`Invalid ByteSize: ${message}`);
};
const fromNumber = (input) => {
	if (!Number.isSafeInteger(input) || input < 0) return invalid$2(`expected a non-negative safe integer, received ${input}`);
	return make$21(BigInt(input));
};
/**
* Parses a byte-size string and throws for invalid syntax, unsupported units,
* or quantities that do not represent non-negative integral bytes.
*
* **Details**
*
* Accepts decimal fractions, canonical SI and IEC symbols, lowercase unit
* names, and whitespace around the quantity and unit. Parsing uses exact
* bigint arithmetic, including above the safe integer range.
*
* @see {@link fromString} for non-throwing validation
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const fromStringUnsafe = (input) => {
	const match = /^\s*(\d+)(?:\.(\d+))?\s*([A-Za-z]+)\s*$/.exec(input);
	if (match === null) return invalid$2(`unsupported syntax ${JSON.stringify(input)}`);
	const unit = unitsByName.get(match[3]);
	if (unit === void 0) return invalid$2(`unsupported unit ${JSON.stringify(match[3])}`);
	const fraction = match[2] ?? "";
	const scale = BigInt(10) ** BigInt(fraction.length);
	const numerator = BigInt(match[1] + fraction) * unit.factor;
	if (numerator % scale !== bigint0) return invalid$2(`${JSON.stringify(input)} does not represent an integral number of bytes`);
	return make$21(numerator / scale);
};
/**
* Decodes a trusted input into a byte size and throws for invalid input.
*
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const fromInputUnsafe = (input) => {
	switch (typeof input) {
		case "bigint":
			if (input < bigint0) return invalid$2(`expected a non-negative bigint, received ${input}`);
			return make$21(input);
		case "number": return fromNumber(input);
		case "string": return fromStringUnsafe(input);
	}
	return invalid$2(`unsupported input ${input}`);
};
/**
* Creates a byte size from a non-negative byte count.
*
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const bytes = (value) => typeof value === "bigint" ? fromInputUnsafe(value) : fromNumber(value);
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const codes = /*#__PURE__*/ (/* @__PURE__ */ new Uint8Array(123)).fill(255);
for (let i = 0; i < 64; i++) codes[/*#__PURE__*/ alphabet.charCodeAt(i)] = i;
codes[/*#__PURE__*/ "=".charCodeAt(0)] = 0;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/hashMap.js
/**
* @since 2.0.0
*/
/** @internal */
const HashMapTypeId = "~effect/HashMap";
/** @internal */
const SHIFT = 5;
/** @internal */
const BUCKET_SIZE = 32;
/** @internal */
/** @internal */
const MIN_ARRAY_NODE = BUCKET_SIZE / 4;
/** @internal */
const MAX_INDEX_NODE = BUCKET_SIZE / 2;
/** @internal */
const BITMAP_INDEX_MASK = 31;
/** @internal */
const popcount = (n) => {
	n = n - (n >>> 1 & 1431655765);
	n = (n & 858993459) + (n >>> 2 & 858993459);
	return (n + (n >>> 4) & 252645135) * 16843009 >>> 24;
};
/** @internal */
const mask = (hash, shift) => hash >>> shift & BITMAP_INDEX_MASK;
/** @internal */
const bitpos = (hash, shift) => 1 << mask(hash, shift);
/** @internal */
const index = (bitmap, bit) => popcount(bitmap & bit - 1);
/** @internal */
function mergeLeaves(edit, shift, hash1, node1, hash2, node2) {
	if (shift > 32) throw new Error("HashMap: max depth exceeded");
	const bit1 = bitpos(hash1, shift);
	const bit2 = bitpos(hash2, shift);
	if (bit1 === bit2) return new IndexedNode(edit, bit1, [mergeLeaves(edit, shift + SHIFT, hash1, node1, hash2, node2)]);
	return new IndexedNode(edit, bit1 | bit2, bit1 >>> 0 < bit2 >>> 0 ? [node1, node2] : [node2, node1]);
}
const hashMapSeed = /*#__PURE__*/ string$1("HashMap");
const entryHash = (key, value) => combine(hash(key), hash(value));
const childrenHash = (children) => {
	let h = 0;
	for (let i = 0; i < children.length; i++) {
		const child = children[i];
		if (child) h ^= child.subtreeHash();
	}
	return h;
};
/** @internal */
var Node = class {
	canEdit(edit) {
		return this.edit === edit;
	}
	subtreeHash() {
		let h = this._hash;
		if (h === void 0) {
			const seen = backEdges;
			h = this.computeHash();
			if (seen === backEdges) this._hash = h;
		}
		return h;
	}
};
/** @internal */
var EmptyNode = class extends Node {
	_tag = "EmptyNode";
	edit = 0;
	get size() {
		return 0;
	}
	get(_shift, _hash, _key) {
		return none();
	}
	has(_shift, _hash, _key) {
		return false;
	}
	set(edit, _shift, hash, key, value, added) {
		added.value = true;
		return new LeafNode(edit, hash, key, value);
	}
	remove(_edit, _shift, _hash, _key, _removed) {
		return this;
	}
	canEdit(_edit) {
		return false;
	}
	computeHash() {
		return 0;
	}
};
/** @internal */
var LeafNode = class LeafNode extends Node {
	_tag = "LeafNode";
	edit;
	hash;
	key;
	value;
	constructor(edit, hash, key, value) {
		super();
		this.edit = edit;
		this.hash = hash;
		this.key = key;
		this.value = value;
	}
	get size() {
		return 1;
	}
	get(_shift, hash, key) {
		if (this.hash === hash && equals$1(this.key, key)) return some(this.value);
		return none();
	}
	has(_shift, hash, key) {
		return this.hash === hash && equals$1(this.key, key);
	}
	set(edit, shift, hash, key, value, added) {
		if (this.canEdit(edit)) this._hash = void 0;
		if (this.hash === hash && equals$1(this.key, key)) {
			if (equals$1(this.value, value)) return this;
			if (this.canEdit(edit)) {
				this.value = value;
				return this;
			}
			return new LeafNode(edit, hash, key, value);
		}
		added.value = true;
		if (this.hash === hash) return new CollisionNode(edit, hash, [[this.key, this.value], [key, value]]);
		const newBit = bitpos(hash, shift);
		const existingBit = bitpos(this.hash, shift);
		if (newBit === existingBit) return new IndexedNode(edit, newBit, [this.set(edit, shift + SHIFT, hash, key, value, added)]);
		return new IndexedNode(edit, newBit | existingBit, newBit >>> 0 < existingBit >>> 0 ? [new LeafNode(edit, hash, key, value), this] : [this, new LeafNode(edit, hash, key, value)]);
	}
	remove(_edit, _shift, hash, key, removed) {
		if (this.hash === hash && equals$1(this.key, key)) {
			removed.value = true;
			return;
		}
		return this;
	}
	computeHash() {
		return entryHash(this.key, this.value);
	}
};
/** @internal */
var CollisionNode = class CollisionNode extends Node {
	_tag = "CollisionNode";
	edit;
	hash;
	entries;
	constructor(edit, hash, entries) {
		super();
		this.edit = edit;
		this.hash = hash;
		this.entries = entries;
	}
	get size() {
		return this.entries.length;
	}
	get(_shift, hash, key) {
		if (this.hash !== hash) return none();
		for (const [k, v] of this.entries) if (equals$1(k, key)) return some(v);
		return none();
	}
	has(_shift, hash, key) {
		if (this.hash !== hash) return false;
		for (const [k] of this.entries) if (equals$1(k, key)) return true;
		return false;
	}
	set(edit, shift, hash, key, value, added) {
		if (this.canEdit(edit)) this._hash = void 0;
		if (this.hash !== hash) {
			added.value = true;
			return mergeLeaves(edit, shift, this.hash, this, hash, new LeafNode(edit, hash, key, value));
		}
		for (let i = 0; i < this.entries.length; i++) if (equals$1(this.entries[i][0], key)) {
			if (equals$1(this.entries[i][1], value)) return this;
			if (this.canEdit(edit)) {
				this.entries[i] = [key, value];
				return this;
			}
			const newEntries = [...this.entries];
			newEntries[i] = [key, value];
			return new CollisionNode(edit, this.hash, newEntries);
		}
		added.value = true;
		if (this.canEdit(edit)) {
			this.entries.push([key, value]);
			return this;
		}
		return new CollisionNode(edit, this.hash, [...this.entries, [key, value]]);
	}
	remove(edit, _shift, hash, key, removed) {
		if (this.canEdit(edit)) this._hash = void 0;
		if (this.hash !== hash) return this;
		const idx = this.entries.findIndex(([k]) => equals$1(k, key));
		if (idx === -1) return this;
		removed.value = true;
		if (this.entries.length === 1) return;
		if (this.entries.length === 2) {
			const remaining = this.entries[idx === 0 ? 1 : 0];
			return new LeafNode(edit, this.hash, remaining[0], remaining[1]);
		}
		if (this.canEdit(edit)) {
			this.entries.splice(idx, 1);
			return this;
		}
		const newEntries = [...this.entries];
		newEntries.splice(idx, 1);
		return new CollisionNode(edit, this.hash, newEntries);
	}
	computeHash() {
		let h = 0;
		const entries = this.entries;
		for (let i = 0; i < entries.length; i++) h ^= entryHash(entries[i][0], entries[i][1]);
		return h;
	}
};
/** @internal */
var IndexedNode = class IndexedNode extends Node {
	_tag = "IndexedNode";
	edit;
	_size;
	bitmap;
	children;
	constructor(edit, bitmap, children) {
		super();
		this.edit = edit;
		this.bitmap = bitmap;
		this.children = children;
	}
	get size() {
		if (this._size === void 0) this._size = this.children.reduce((acc, child) => acc + child.size, 0);
		return this._size;
	}
	get(shift, hash, key) {
		const bit = bitpos(hash, shift);
		if ((this.bitmap & bit) === 0) return none();
		const idx = index(this.bitmap, bit);
		return this.children[idx].get(shift + SHIFT, hash, key);
	}
	has(shift, hash, key) {
		const bit = bitpos(hash, shift);
		if ((this.bitmap & bit) === 0) return false;
		const idx = index(this.bitmap, bit);
		return this.children[idx].has(shift + SHIFT, hash, key);
	}
	set(edit, shift, hash, key, value, added) {
		if (this.canEdit(edit)) this._hash = void 0;
		const bit = bitpos(hash, shift);
		const idx = index(this.bitmap, bit);
		if ((this.bitmap & bit) !== 0) {
			const child = this.children[idx];
			const newChild = child.set(edit, shift + SHIFT, hash, key, value, added);
			if (child === newChild) return this;
			if (this.canEdit(edit)) {
				this.children[idx] = newChild;
				return this;
			}
			const newChildren = [...this.children];
			newChildren[idx] = newChild;
			return new IndexedNode(edit, this.bitmap, newChildren);
		} else {
			added.value = true;
			const newChild = new LeafNode(edit, hash, key, value);
			const newBitmap = this.bitmap | bit;
			if (this.canEdit(edit)) {
				this.children.splice(idx, 0, newChild);
				this.bitmap = newBitmap;
				this._size = void 0;
				if (this.children.length > MAX_INDEX_NODE) return this.expand(edit, newBitmap, this.children);
				return this;
			}
			const newChildren = [...this.children];
			newChildren.splice(idx, 0, newChild);
			if (newChildren.length > MAX_INDEX_NODE) return this.expand(edit, newBitmap, newChildren);
			return new IndexedNode(edit, newBitmap, newChildren);
		}
	}
	remove(edit, shift, hash, key, removed) {
		if (this.canEdit(edit)) this._hash = void 0;
		const bit = bitpos(hash, shift);
		if ((this.bitmap & bit) === 0) return this;
		const idx = index(this.bitmap, bit);
		const child = this.children[idx];
		const newChild = child.remove(edit, shift + SHIFT, hash, key, removed);
		if (!removed.value) return this;
		if (newChild === void 0) {
			const newBitmap = this.bitmap ^ bit;
			if (newBitmap === 0) return;
			if (this.children.length === 2) {
				const remaining = this.children[idx === 0 ? 1 : 0];
				if (remaining._tag === "LeafNode") return remaining;
			}
			if (this.canEdit(edit)) {
				this.children.splice(idx, 1);
				this.bitmap = newBitmap;
				this._size = void 0;
				return this;
			}
			const newChildren = [...this.children];
			newChildren.splice(idx, 1);
			return new IndexedNode(edit, newBitmap, newChildren);
		}
		if (child === newChild) return this;
		if (this.canEdit(edit)) {
			this.children[idx] = newChild;
			return this;
		}
		const newChildren = [...this.children];
		newChildren[idx] = newChild;
		return new IndexedNode(edit, this.bitmap, newChildren);
	}
	expand(edit, bitmap, children) {
		const nodes = new globalThis.Array(BUCKET_SIZE);
		let j = 0;
		for (let i = 0; i < BUCKET_SIZE; i++) if ((bitmap & 1 << i) !== 0) nodes[i] = children[j++];
		return new ArrayNode(edit, children.length, nodes);
	}
	computeHash() {
		return childrenHash(this.children);
	}
};
/** @internal */
var ArrayNode = class ArrayNode extends Node {
	_tag = "ArrayNode";
	edit;
	_size;
	count;
	children;
	constructor(edit, count, children) {
		super();
		this.edit = edit;
		this.count = count;
		this.children = children;
	}
	get size() {
		if (this._size === void 0) this._size = this.children.reduce((acc, child) => acc + (child?.size ?? 0), 0);
		return this._size;
	}
	get(shift, hash, key) {
		const idx = mask(hash, shift);
		const child = this.children[idx];
		return child ? child.get(shift + SHIFT, hash, key) : none();
	}
	has(shift, hash, key) {
		const idx = mask(hash, shift);
		const child = this.children[idx];
		return child ? child.has(shift + SHIFT, hash, key) : false;
	}
	set(edit, shift, hash, key, value, added) {
		if (this.canEdit(edit)) this._hash = void 0;
		const idx = mask(hash, shift);
		const child = this.children[idx];
		if (child) {
			const newChild = child.set(edit, shift + SHIFT, hash, key, value, added);
			if (child === newChild) return this;
			if (this.canEdit(edit)) {
				this.children[idx] = newChild;
				return this;
			}
			const newChildren = [...this.children];
			newChildren[idx] = newChild;
			return new ArrayNode(edit, this.count, newChildren);
		} else {
			added.value = true;
			const newChild = new LeafNode(edit, hash, key, value);
			if (this.canEdit(edit)) {
				this.children[idx] = newChild;
				this.count++;
				this._size = void 0;
				return this;
			}
			const newChildren = [...this.children];
			newChildren[idx] = newChild;
			return new ArrayNode(edit, this.count + 1, newChildren);
		}
	}
	remove(edit, shift, hash, key, removed) {
		if (this.canEdit(edit)) this._hash = void 0;
		const idx = mask(hash, shift);
		const child = this.children[idx];
		if (!child) return this;
		const newChild = child.remove(edit, shift + SHIFT, hash, key, removed);
		if (!removed.value) return this;
		const newCount = this.count - (newChild ? 0 : 1);
		if (newCount < MIN_ARRAY_NODE) return this.pack(edit, idx, newChild);
		if (child === newChild) return this;
		if (this.canEdit(edit)) {
			this.children[idx] = newChild;
			if (!newChild) this.count = newCount;
			this._size = void 0;
			return this;
		}
		const newChildren = [...this.children];
		newChildren[idx] = newChild;
		return new ArrayNode(edit, newCount, newChildren);
	}
	pack(edit, excludeIdx, newChild) {
		const children = [];
		let bitmap = 0;
		let bit = 1;
		for (let i = 0; i < this.children.length; i++) {
			const child = i === excludeIdx ? newChild : this.children[i];
			if (child) {
				children.push(child);
				bitmap |= bit;
			}
			bit <<= 1;
		}
		return new IndexedNode(edit, bitmap, children);
	}
	computeHash() {
		return childrenHash(this.children);
	}
};
var HashMapIterator = class {
	stack;
	project;
	entries = [];
	index = 0;
	constructor(root, project) {
		this.stack = [root];
		this.project = project;
	}
	next() {
		while (true) {
			if (this.index < this.entries.length) {
				const entry = this.entries[this.index++];
				return {
					done: false,
					value: this.project(entry[0], entry[1])
				};
			}
			if (this.stack.length === 0) return {
				done: true,
				value: void 0
			};
			const node = this.stack.pop();
			switch (node._tag) {
				case "LeafNode": {
					const leaf = node;
					return {
						done: false,
						value: this.project(leaf.key, leaf.value)
					};
				}
				case "CollisionNode":
					this.entries = node.entries;
					this.index = 0;
					break;
				case "IndexedNode":
				case "ArrayNode": {
					const children = node.children;
					for (let i = children.length - 1; i >= 0; i--) {
						const child = children[i];
						if (child) this.stack.push(child);
					}
				}
			}
		}
	}
	[Symbol.iterator]() {
		return this;
	}
};
const toEntry = (key, value) => [key, value];
const toValue = (_, value) => value;
/** @internal */
var HashMapImpl = class {
	[HashMapTypeId] = HashMapTypeId;
	_editable;
	_edit;
	_root;
	_size;
	constructor(editable, edit, root, size) {
		this._editable = editable;
		this._edit = edit;
		this._root = root;
		this._size = size;
	}
	get size() {
		return this._size;
	}
	[Symbol.iterator]() {
		return new HashMapIterator(this._root, toEntry);
	}
	[symbol](that) {
		if (isHashMap(that)) {
			const thatImpl = that;
			if (this.size !== thatImpl.size) return false;
			for (const [key, value] of this) {
				const otherValue = pipe(that, get$3(key));
				if (isNone(otherValue) || !equals$1(value, otherValue.value)) return false;
			}
			return true;
		}
		return false;
	}
	[symbol$1]() {
		return optimize(hashMapSeed ^ this._root.subtreeHash());
	}
	[NodeInspectSymbol]() {
		return toJson(this);
	}
	toString() {
		return `HashMap(${format$1(Array.from(this))})`;
	}
	toJSON() {
		return {
			_id: "HashMap",
			values: Array.from(this).map(([k, v]) => [toJson(k), toJson(v)])
		};
	}
	pipe() {
		return pipeArguments(this, arguments);
	}
};
/** @internal */
const emptyNode = /*#__PURE__*/ new EmptyNode();
/** @internal */
const isHashMap = (u) => hasProperty(u, HashMapTypeId);
/** @internal */
const empty$4 = () => new HashMapImpl(false, 0, emptyNode, 0);
/** @internal */
const get$3 = /*#__PURE__*/ dual(2, (self, key) => {
	return self._root.get(0, hash(key), key);
});
/** @internal */
const has$2 = /*#__PURE__*/ dual(2, (self, key) => {
	return self._root.has(0, hash(key), key);
});
const setHash = (self, key, hash, value) => {
	const impl = self;
	const added = { value: false };
	const edit = impl._editable ? impl._edit : NaN;
	const newRoot = impl._root.set(edit, 0, hash, key, value, added);
	if (impl._editable) {
		impl._root = newRoot;
		if (added.value) impl._size++;
		return self;
	}
	if (impl._root === newRoot) return self;
	return new HashMapImpl(false, impl._edit, newRoot, impl._size + (added.value ? 1 : 0));
};
/** @internal */
const set$4 = /*#__PURE__*/ dual(3, (self, key, value) => {
	return setHash(self, key, hash(key), value);
});
/** @internal */
const keys$1 = (self) => new HashMapIterator(self._root, identity);
/** @internal */
const values$2 = (self) => new HashMapIterator(self._root, toValue);
/** @internal */
const size$1 = (self) => self.size;
const removeHash = (self, key, hash) => {
	const impl = self;
	const removed = { value: false };
	const edit = impl._editable ? impl._edit : NaN;
	const newRoot = impl._root.remove(edit, 0, hash, key, removed);
	if (!removed.value) return self;
	if (impl._editable) {
		impl._root = newRoot ?? emptyNode;
		impl._size--;
		return self;
	}
	if (newRoot === void 0) return empty$4();
	return new HashMapImpl(false, impl._edit, newRoot, impl._size - 1);
};
/** @internal */
const remove$4 = /*#__PURE__*/ dual(2, (self, key) => {
	return removeHash(self, key, hash(key));
});
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/HashMap.js
/**
* Stores key/value entries in an immutable hash map.
*
* A `HashMap<Key, Value>` hashes keys and resolves matches with Effect's
* structural equality rules. Lookup, insertion, removal, and transformation
* operations return new maps, while temporary mutation helpers support efficient
* batch updates. This module also includes constructors, iteration, conversion,
* mapping, filtering, and reducing helpers.
*
* @stability stable
* @since 2.0.0
*/
/**
* Creates a new empty `HashMap`.
*
* **Example** (Creating an empty HashMap)
*
* ```ts import.meta.vitest
* import { HashMap } from "effect"
*
* HashMap.empty<string, number>() // => HashMap.empty()
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const empty$3 = empty$4;
/**
* Looks up the value for the specified key in the `HashMap` safely using the
* internal hashing function.
*
* **Example** (Looking up values)
*
* ```ts import.meta.vitest
* import { HashMap, Option } from "effect"
*
* const map = HashMap.make(["a", 1], ["b", 2])
*
* HashMap.get(map, "a") // => Option.some(1)
* HashMap.get(map, "c") // => Option.none()
*
* // Using pipe syntax
* HashMap.get("b")(map) // => Option.some(2)
* ```
*
* @stability stable
* @category getters
* @since 2.0.0
*/
const get$2 = get$3;
/**
* Checks whether the specified key has an entry in the `HashMap`.
*
* **Example** (Checking for keys)
*
* ```ts import.meta.vitest
* import { HashMap } from "effect"
*
* const map = HashMap.make(["a", 1], ["b", 2])
*
* HashMap.has(map, "a") // => true
* HashMap.has(map, "c") // => false
*
* // Using pipe syntax
* HashMap.has("b")(map) // => true
* ```
*
* @stability stable
* @category predicates
* @since 2.0.0
*/
const has$1 = has$2;
/**
* Sets the specified key to the specified value using the internal hashing
* function.
*
* **Example** (Setting a value)
*
* ```ts import.meta.vitest
* import { HashMap } from "effect"
*
* const map1 = HashMap.make(["a", 1])
* HashMap.set(map1, "b", 2) // => HashMap.make(["a", 1], ["b", 2])
*
* // Original map is unchanged
* map1 // => HashMap.make(["a", 1])
* ```
*
* @stability stable
* @category transforming
* @since 2.0.0
*/
const set$3 = set$4;
/**
* Returns an `IterableIterator` of the keys within the `HashMap`.
*
* **Example** (Iterating keys)
*
* ```ts import.meta.vitest
* import { HashMap } from "effect"
*
* const map = HashMap.make(["a", 1], ["b", 2], ["c", 3])
* Array.from(HashMap.keys(map)).sort() // => ["a", "b", "c"]
* ```
*
* @stability stable
* @category getters
* @since 2.0.0
*/
const keys = keys$1;
/**
* Returns an `IterableIterator` of the values within the `HashMap`.
*
* **Example** (Iterating values)
*
* ```ts import.meta.vitest
* import { HashMap } from "effect"
*
* const map = HashMap.make(["a", 1], ["b", 2], ["c", 3])
* Array.from(HashMap.values(map)).sort() // => [1, 2, 3]
* ```
*
* @stability stable
* @category getters
* @since 2.0.0
*/
const values$1 = values$2;
/**
* Returns an `Array` of the values within the `HashMap`.
*
* **Example** (Converting values to an array)
*
* ```ts import.meta.vitest
* import { HashMap } from "effect"
*
* const employees = HashMap.make(
*   ["alice", { department: "engineering", salary: 90000 }],
*   ["bob", { department: "marketing", salary: 75000 }],
*   ["charlie", { department: "engineering", salary: 95000 }]
* )
*
* // Extract all employee records
* const allEmployees = HashMap.toValues(employees)
* allEmployees.length // => 3
*
* // Calculate total salary
* allEmployees.reduce((sum, emp) => sum + emp.salary, 0) // => 260000
*
* // Filter by department
* allEmployees.filter((emp) => emp.department === "engineering").length // => 2
* ```
*
* @stability stable
* @category getters
* @since 3.13.0
*/
const toValues = (self) => Array.from(values$1(self));
/**
* Returns the number of entries within the `HashMap`.
*
* **Example** (Getting the size)
*
* ```ts import.meta.vitest
* import { HashMap } from "effect"
*
* const emptyMap = HashMap.empty<string, number>()
* const map = HashMap.make(["a", 1], ["b", 2], ["c", 3])
*
* HashMap.size(emptyMap) // => 0
* HashMap.size(map) // => 3
* ```
*
* @stability stable
* @category getters
* @since 2.0.0
*/
const size = size$1;
/**
* Removes the entry for the specified key in the `HashMap` using the internal
* hashing function.
*
* **Example** (Removing a key)
*
* ```ts import.meta.vitest
* import { HashMap } from "effect"
*
* const map1 = HashMap.make(["a", 1], ["b", 2], ["c", 3])
* const map2 = HashMap.remove(map1, "b")
*
* map2 // => HashMap.make(["a", 1], ["c", 3])
* ```
*
* @stability stable
* @category transforming
* @since 2.0.0
*/
const remove$3 = remove$4;
({ ...BaseProto });
({ ...BaseProto });
({ ...PipeInspectableProto });
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/schema/annotations.js
/** @internal */
function resolve$1(ast) {
	return ast.checks ? ast.checks[ast.checks.length - 1].annotations : ast.annotations;
}
/** @internal */
const STRUCTURAL_ANNOTATION_KEY = "~structural";
/** @internal */
const SENTINELS_ANNOTATION_KEY = "~sentinels";
/** @internal */
const CONSTRUCTOR_ANNOTATION_KEY = "~constructor";
/** @internal */
const getExpected = /*#__PURE__*/ memoize((ast) => {
	const identifier = resolve$1(ast)?.identifier;
	if (typeof identifier === "string") return identifier;
	return ast.getExpected(getExpected);
});
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/schema/parser.js
/** @internal */
const missing = /*#__PURE__*/ Symbol();
/** @internal */
const succeed = succeed$4;
/** @internal */
const missingExit = /*#__PURE__*/ succeed(missing);
/** @internal */
const sameExit = /*#__PURE__*/ succeed(missing);
/** @internal */
const toOption = (value) => value === missing ? none() : some(value);
/** @internal */
const fromOptionExit = (option) => option._tag === "None" ? missingExit : succeed(option.value);
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/SchemaIssue.js
/**
* Describes problems found while decoding, encoding, or checking data with
* schemas.
*
* An `Issue` records what failed and, for nested data, where the failure
* happened. The Schema system uses these values for missing keys, unexpected
* keys, invalid types, invalid values, failed filters, failed transformations,
* and alternatives that did not match. This module also formats issues.
*
* @stability stable
* @since 4.0.0
*/
const TypeId$22 = "~effect/SchemaIssue/Issue";
/**
* Returns `true` if the given value is an {@link Issue}.
*
* **When to use**
*
* Use when you need to narrow an `unknown` value to `Issue` in error-handling
* code, such as distinguishing an `Issue` from other error types in a catch-all
* handler.
*
* **Details**
*
* - Checks for the internal `TypeId` brand on the value.
*
* **Example** (Type-guarding an unknown error)
*
* ```ts import.meta.vitest
* import { SchemaIssue } from "effect"
*
* const issue = new SchemaIssue.MissingKey(undefined)
* SchemaIssue.isIssue(issue) // => true
* SchemaIssue.isIssue("not an issue") // => false
* ```
*
* @see {@link Issue}
*
* @stability stable
* @category guards
* @since 4.0.0
*/
function isIssue(u) {
	return hasProperty(u, TypeId$22) && u[TypeId$22] === TypeId$22;
}
/**
* Returns `true` when an issue contains an input reported by the schema parser.
*
* **When to use**
*
* Use when reading `Issue.input`, especially when `undefined` is a valid input
* value.
*
* **Details**
*
* Reported input is stored as an own property. This guard checks for that
* property and narrows `input` from optional to required.
*
* **Example** (Reading a reported input)
*
* ```ts import.meta.vitest
* import { Result, Schema, SchemaIssue } from "effect"
*
* const result = Schema.decodeUnknownResult(Schema.String)(1, { reportInput: true })
* if (Result.isFailure(result) && SchemaIssue.hasInput(result.failure.issue)) {
*   result.failure.issue.input // => 1
* }
* ```
*
* @see {@link Issue} for the complete issue model
*
* @stability stable
* @category guards
* @since 4.0.0
*/
function hasInput(issue) {
	return Object.hasOwn(issue, "input");
}
var IssueNodeImpl = class {
	[TypeId$22] = TypeId$22;
	constructor(input, options) {
		if (options?.reportInput === true && input !== missing) this.input = input;
	}
};
/**
* Constructs a schema issue for a failed refinement check.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Filter$1 = class extends IssueNodeImpl {
	_tag = "Filter";
	/**
	* The filter that failed.
	*/
	filter;
	/**
	* The issue that occurred.
	*/
	issue;
	constructor(filter, issue, input, options) {
		super(input, options);
		this.filter = filter;
		this.issue = issue;
	}
};
/**
* Constructs a schema issue for a failed transformation.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Encoding = class extends IssueNodeImpl {
	_tag = "Encoding";
	/**
	* The schema that caused the issue.
	*/
	ast;
	/**
	* The issue that occurred.
	*/
	issue;
	constructor(ast, issue, input, options) {
		super(input, options);
		this.ast = ast;
		this.issue = issue;
	}
};
/**
* Constructs a schema issue that points to a nested location.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Pointer = class extends IssueNodeImpl {
	_tag = "Pointer";
	/**
	* The path to the location in the input that caused the issue.
	*/
	path;
	/**
	* The issue that occurred.
	*/
	issue;
	constructor(path, issue) {
		super();
		this.path = path;
		this.issue = issue;
	}
};
/**
* Constructs a schema issue for a missing key or tuple index.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const MissingKey = class extends IssueNodeImpl {
	_tag = "MissingKey";
	/**
	* The metadata for the issue.
	*/
	annotations;
	constructor(annotations) {
		super();
		this.annotations = annotations;
	}
};
/**
* Constructs a schema issue for an unexpected key or tuple index.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const UnexpectedKey = class extends IssueNodeImpl {
	_tag = "UnexpectedKey";
	/**
	* The schema that caused the issue.
	*/
	ast;
	constructor(ast, input, options) {
		super(input, options);
		this.ast = ast;
	}
};
/**
* Constructs a schema issue that groups multiple child issues.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Composite = class extends IssueNodeImpl {
	_tag = "Composite";
	/**
	* The schema that caused the issue.
	*/
	ast;
	/**
	* The issues that occurred.
	*/
	issues;
	constructor(ast, issues, input, options) {
		super(input, options);
		this.ast = ast;
		this.issues = issues;
	}
};
/**
* Constructs a schema issue for an input with an invalid runtime type.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const InvalidType = class extends IssueNodeImpl {
	_tag = "InvalidType";
	/**
	* The schema that caused the issue.
	*/
	ast;
	constructor(ast, input, options) {
		super(input, options);
		this.ast = ast;
	}
};
/**
* Constructs a schema issue for a value that violates a constraint.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const InvalidValue = class extends IssueNodeImpl {
	_tag = "InvalidValue";
	/**
	* The metadata for the issue.
	*/
	annotations;
	constructor(annotations, input, options) {
		super(input, options);
		this.annotations = annotations;
	}
};
/**
* Constructs a schema issue for a value that matches no union member.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const AnyOf = class extends IssueNodeImpl {
	_tag = "AnyOf";
	/**
	* The schema that caused the issue.
	*/
	ast;
	/**
	* The issues that occurred.
	*/
	issues;
	constructor(ast, issues, input, options) {
		super(input, options);
		this.ast = ast;
		this.issues = issues;
	}
};
/**
* Constructs a schema issue for a value that matches multiple union members.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const OneOf = class extends IssueNodeImpl {
	_tag = "OneOf";
	/**
	* The schema that caused the issue.
	*/
	ast;
	/**
	* The schemas that were successful.
	*/
	successes;
	constructor(ast, successes, input, options) {
		super(input, options);
		this.ast = ast;
		this.successes = successes;
	}
};
function makeFilterIssue(entry, input, options) {
	if (isIssue(entry)) return entry;
	if (typeof entry === "string") return new InvalidValue({ message: entry }, input, options);
	const inner = typeof entry.issue === "string" ? new InvalidValue({ message: entry.issue }, input, options) : entry.issue;
	return new Pointer(entry.path, inner);
}
/** @internal */
function makeSingle(out, input, options) {
	if (out === void 0) return;
	if (typeof out === "boolean") return out ? void 0 : new InvalidValue(void 0, input, options);
	return makeFilterIssue(out, input, options);
}
/** @internal */
function normalizeFilterOutput(ast, out, input, options) {
	if (Array.isArray(out)) {
		if (!isReadonlyArrayNonEmpty(out)) return;
		return out.length === 1 ? makeFilterIssue(out[0], input, options) : new Composite(ast, map$6(out, (entry) => makeFilterIssue(entry, input, options)), input, options);
	}
	return makeSingle(out, input, options);
}
/**
* Returns the built-in {@link LeafHook} used by default formatters.
*
* **When to use**
*
* Use as the default leaf renderer when customizing only the {@link CheckHook}.
*
* **Details**
*
* - Checks for a `message` annotation first; returns it if present.
* - For `InvalidValue`, an `expected` annotation uses the standard expected
*   value message and includes reported input when available.
* - Otherwise generates a default message per `_tag`. When the issue reports
*   input, the message includes its formatted value where applicable:
*   - `InvalidType` → `"Expected <type>"` or `"Expected <type>, got <input>"`
*   - `InvalidValue` → `"Expected a valid value"` or `"Invalid data <input>"`
*   - `MissingKey` → `"Missing key"`
*   - `UnexpectedKey` → `"Expected no excess property"` or
*     `"Unexpected key with value <input>"`
*   - `Forbidden` → `"Forbidden operation"`
*   - `OneOf` → `"Expected exactly one member to match"` or
*     `"Expected exactly one member to match the input <input>"`
*
* **Example** (Formatting Standard Schema issues with defaultLeafHook)
*
* ```ts import.meta.vitest
* import { SchemaIssue } from "effect"
*
* const formatter = SchemaIssue.makeFormatterStandardSchemaV1({
*   leafHook: SchemaIssue.defaultLeafHook
* })
* formatter(new SchemaIssue.MissingKey(undefined)) // => { issues: [{ path: [], message: "Missing key" }] }
* ```
*
* @see {@link LeafHook}
* @see {@link makeFormatterStandardSchemaV1}
*
* @stability stable
* @category formatting
* @since 4.0.0
*/
const defaultLeafHook = (issue) => {
	const message = findMessage(issue);
	if (message !== void 0) return message;
	switch (issue._tag) {
		case "InvalidType": return getExpectedMessage(getExpected(issue.ast), issue);
		case "InvalidValue": {
			const expected = findExpected(issue);
			if (expected !== void 0) return getExpectedMessage(expected, issue);
			const input = formatInput(issue);
			return input === void 0 ? "Expected a valid value" : `Invalid data ${input}`;
		}
		case "MissingKey": return "Missing key";
		case "UnexpectedKey": {
			const input = formatInput(issue);
			return input === void 0 ? "Expected no excess property" : `Unexpected key with value ${input}`;
		}
		case "Forbidden": return "Forbidden operation";
		case "OneOf": {
			const input = formatInput(issue);
			return input === void 0 ? "Expected exactly one member to match" : `Expected exactly one member to match the input ${input}`;
		}
	}
};
/**
* Returns the built-in {@link CheckHook} used by default formatters.
*
* **When to use**
*
* Use as the default filter renderer when customizing only the {@link LeafHook}.
*
* **Details**
*
* - Looks for a `message` annotation on the inner issue first, then on the
*   filter itself.
* - Returns `undefined` when no annotation is found, causing the formatter to
*   fall back to `"Expected <filter>"` or, when the filter reports input,
*   `"Expected <filter>, got <input>"`.
*
* @see {@link CheckHook}
* @see {@link makeFormatterStandardSchemaV1}
*
* @stability stable
* @category formatting
* @since 4.0.0
*/
const defaultCheckHook = (issue) => findMessage(issue.issue) ?? findMessage(issue);
function formatInput(issue) {
	return hasInput(issue) ? format$1(issue.input) : void 0;
}
function findExpected(issue) {
	const expected = issue.annotations?.expected;
	return typeof expected === "string" ? expected : void 0;
}
function getExpectedMessage(expected, issue) {
	const input = formatInput(issue);
	return input === void 0 ? `Expected ${expected}` : `Expected ${expected}, got ${input}`;
}
function formatCheck(check) {
	const expected = check.annotations?.expected;
	if (typeof expected === "string") return expected;
	switch (check._tag) {
		case "Filter": return "<filter>";
		case "FilterGroup": return check.checks.map((check) => formatCheck(check)).join(" & ");
	}
}
/**
* Creates a {@link Formatter} that converts an {@link Issue} into a
* human-readable multi-line string.
*
* **When to use**
*
* Use when you need to format a `SchemaIssue.Issue` as error messages for
* logging, CLI output, or developer-facing diagnostics.
*
* **Details**
*
* - Flattens the issue tree into `{ message, path }` entries using
*   {@link defaultLeafHook} and {@link defaultCheckHook}.
* - Includes reported input in default messages when the node producing the
*   message has an `input` field.
* - Each entry is rendered as `"<message>"` or `"<message>\n  at <path>"`.
* - Multiple entries are joined with newlines.
*
* **Gotchas**
*
* Formatting an issue can disclose input retained with `reportInput: true`.
* Wrapper inputs are not inherited by child messages, and custom messages are
* returned unchanged.
*
* **Example** (Formatting an issue as a string)
*
* ```ts import.meta.vitest
* import { SchemaIssue } from "effect"
*
* const formatter = SchemaIssue.makeFormatterDefault()
* formatter(new SchemaIssue.MissingKey(undefined)) // => "Missing key"
* ```
*
* @see {@link makeFormatterStandardSchemaV1} — produces Standard Schema V1 format instead
* @see {@link Formatter}
*
* @stability stable
* @category formatting
* @since 4.0.0
*/
function makeFormatterDefault() {
	return (issue) => formatIssue(issue, "");
}
/** @internal */
const defaultFormatter = /*#__PURE__*/ makeFormatterDefault();
function formatIssue(issue, path) {
	let message;
	switch (issue._tag) {
		case "Filter": {
			const annotated = defaultCheckHook(issue);
			if (annotated !== void 0) message = annotated;
			else {
				if (issue.issue._tag !== "InvalidValue") return formatIssue(issue.issue, path);
				const expected = findExpected(issue.issue);
				message = expected === void 0 ? getExpectedMessage(formatCheck(issue.filter), issue) : getExpectedMessage(expected, issue.issue);
			}
			break;
		}
		case "Encoding": return formatIssue(issue.issue, path);
		case "Pointer": return formatIssue(issue.issue, path + formatPath(issue.path));
		case "Composite":
		case "AnyOf":
			if (issue._tag === "Composite" || issue.issues.length > 0) return issue.issues.map((issue) => formatIssue(issue, path)).join("\n");
			message = findMessage(issue) ?? getExpectedMessage(getExpected(issue.ast), issue);
			break;
		default: message = defaultLeafHook(issue);
	}
	return path ? `${message}\n  at ${path}` : message;
}
function findMessage(issue) {
	if (issue._tag === "Pointer") return;
	if (issue._tag === "Encoding") return findMessage(issue.issue);
	const message = (issue._tag === "Filter" ? issue.filter.annotations : "annotations" in issue ? issue.annotations : issue.ast.annotations)?.[issue._tag === "MissingKey" ? "messageMissingKey" : issue._tag === "UnexpectedKey" ? "messageUnexpectedKey" : "message"];
	if (typeof message === "string") return message;
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/schema/cause.js
/** @internal */
function getSchemaIssue(cause) {
	let issue;
	for (const reason of cause.reasons) {
		if (!isFailReason(reason) || !isIssue(reason.error)) return;
		issue ??= reason.error;
	}
	return issue;
}
/** @internal */
function getSchemaIssueOrThrow(cause, message) {
	const issue = getSchemaIssue(cause);
	if (issue === void 0) throw new Error(message, { cause });
	return issue;
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/SchemaGetter.js
const makeGetter = (fields) => Object.assign(Object.create(Prototype$1), fields);
const passthrough_$1 = /*#__PURE__*/ makeGetter({ _tag: "Passthrough" });
function passthrough$1() {
	return passthrough_$1;
}
/**
* Creates a getter that applies a pure function to present values.
*
* **When to use**
*
* Use when you need a schema getter for a pure, infallible transformation
* between types.
* - Building encode/decode pairs for `Schema.decodeTo`.
*
* **Details**
*
* - This is the most commonly used constructor.
* - Transforms `Some(e)` to `Some(f(e))` and leaves `None` unchanged.
* - Skips `None` inputs — only called when a value is present.
* - Never fails.
*
* **Example** (Transforming strings to numbers)
*
* ```ts import.meta.vitest
* import { Schema, SchemaGetter } from "effect"
*
* const NumberFromString = Schema.String.pipe(
*   Schema.decodeTo(Schema.Number, {
*     decode: SchemaGetter.transform((s) => Number(s)),
*     encode: SchemaGetter.transform((n) => String(n))
*   })
* )
* Schema.decodeSync(NumberFromString)("42") // => 42
* ```
*
* @see {@link transformEffect} when the transformation returns an `Effect`
* @see {@link transformOptional} when you need to handle `None` inputs
* @see {@link passthrough} when no transformation is needed
*
* @stability stable
* @category transforming
* @since 4.0.0
*/
function transform$1(f) {
	return makeGetter({
		_tag: "Transform",
		transform: f
	});
}
/**
* Creates a getter that applies an effectful transformation to present values.
*
* **When to use**
*
* Use when you need a schema getter for a transformation that may fail, require
* Effect services, or run asynchronously.
*
* **Details**
*
* - Skips `None` inputs — only called when a value is present.
* - On success, wraps the result in `Some`.
* - On failure, propagates the `Issue`.
*
* **Example** (Parsing with failure)
*
* ```ts import.meta.vitest
* import { Effect, Option, SchemaGetter, SchemaIssue } from "effect"
*
* const safeParseInt = SchemaGetter.transformEffect<number, string>(
*   (s, options) => {
*     const n = parseInt(s, 10)
*     return isNaN(n)
*       ? Effect.fail(new SchemaIssue.InvalidValue({ message: "not an integer" }, s, options))
*       : Effect.succeed(n)
*   }
* )
* await Effect.runPromise(SchemaGetter.run(safeParseInt, Option.some("42"), {})) // => Option.some(42)
* ```
*
* @see {@link transform} when transformation cannot fail
* @see {@link transformOptionalEffect} when you need full `Option` control over the output
*
* @stability stable
* @category transforming
* @since 4.0.0
*/
function transformEffect$1(f) {
	return makeGetter({
		_tag: "TransformEffect",
		transform: f
	});
}
/**
* Coerces any value to a `string` using the global `String()` constructor.
*
* **When to use**
*
* Use when you need a schema getter to coerce a present encoded value to a
* string with `String()`.
*
* **Details**
*
* The getter is pure, never fails, and delegates to `globalThis.String`.
*
* **Example** (Coercing to a string)
*
* ```ts import.meta.vitest
* import { Effect, Option, SchemaGetter } from "effect"
*
* const toString = SchemaGetter.String<number>()
* Effect.runSync(SchemaGetter.run(toString, Option.some(42), {})) // => Option.some("42")
* ```
*
* @see {@link transform} for custom string conversions
*
* @stability stable
* @category converting
* @since 4.0.0
*/
function String$4() {
	return transform$1(globalThis.String);
}
/**
* Coerces any value to a `number` using the global `Number()` constructor.
*
* **When to use**
*
* Use when you need a schema getter to coerce a present encoded value to a
* number with `Number()`.
*
* **Details**
*
* The getter is pure, never fails, and delegates to `globalThis.Number`. It may
* produce `NaN` for non-numeric inputs.
*
* **Example** (Coercing to a number)
*
* ```ts import.meta.vitest
* import { Effect, Option, SchemaGetter } from "effect"
*
* const toNumber = SchemaGetter.Number<string>()
* Effect.runSync(SchemaGetter.run(toNumber, Option.some("42"), {})) // => Option.some(42)
* ```
*
* @see {@link transformEffect} for effectful or validated number parsing
*
* @stability stable
* @category converting
* @since 4.0.0
*/
function Number$3() {
	return transform$1(globalThis.Number);
}
function parseJson$1(options) {
	return transformEffect$1((input, parseOptions) => try_({
		try: () => JSON.parse(input, options?.reviver),
		catch: () => new InvalidValue({ expected: "a valid JSON string" }, input, parseOptions)
	}));
}
/**
* Stringifies a present value using `JSON.stringify`.
*
* **When to use**
*
* Use when you need a schema getter to serialize a present decoded value to
* JSON text during encoding.
*
* **Details**
*
* - Skips `None` inputs.
* - If `JSON.stringify` throws or returns `undefined`, fails with
*   `SchemaIssue.InvalidValue`.
* - Supports optional `replacer` and `space` options, matching
*   `JSON.stringify`.
*
* **Example** (Stringifying JSON)
*
* ```ts import.meta.vitest
* import { Effect, Option, SchemaGetter } from "effect"
*
* const stringify = SchemaGetter.stringifyJson()
* const result = await Effect.runPromise(SchemaGetter.run(stringify, Option.some({ a: 1 }), {}))
* result // => Option.some("{\"a\":1}")
* ```
*
* @see {@link parseJson} for the inverse operation
*
* @stability stable
* @category encoding
* @since 4.0.0
*/
function stringifyJson(options) {
	return transformEffect$1((input, parseOptions) => try_({
		try: () => {
			const output = JSON.stringify(input, options?.replacer, options?.space);
			if (output === void 0) throw new TypeError("Value cannot be represented as JSON");
			return output;
		},
		catch: () => new InvalidValue({ expected: "a JSON-serializable value" }, input, parseOptions)
	}));
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/SchemaTransformation.js
/**
* Constructs schema middleware from its decode and encode functions.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Middleware = class extends Class$1 {
	_tag = "Middleware";
	decode;
	encode;
	constructor(decode, encode) {
		super();
		this.decode = decode;
		this.encode = encode;
	}
	flip() {
		return new Middleware(this.encode, this.decode);
	}
};
const TypeId$21 = "~effect/SchemaTransformation/Transformation";
/**
* Constructs a bidirectional schema transformation from its decode and encode getters.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Transformation = class extends Class$1 {
	[TypeId$21] = TypeId$21;
	_tag = "Transformation";
	decode;
	encode;
	constructor(decode, encode) {
		super();
		this.decode = decode;
		this.encode = encode;
	}
	flip() {
		return new Transformation(this.encode, this.decode);
	}
};
/**
* Returns `true` if `u` is a `Transformation` instance.
*
* **When to use**
*
* Use to check whether a value is already a schema transformation before
* wrapping it.
*
* **Details**
*
* - Pure predicate, no side effects.
* - Acts as a TypeScript type guard.
*
* **Example** (Checking a value)
*
* ```ts import.meta.vitest
* import { SchemaTransformation } from "effect"
*
* SchemaTransformation.isTransformation(SchemaTransformation.trim()) // => true
* SchemaTransformation.isTransformation({ decode: null, encode: null }) // => false
* ```
*
* @see {@link Transformation}
* @see {@link makeTransformation}
*
* @stability stable
* @category guards
* @since 4.0.0
*/
function isTransformation(u) {
	return hasProperty(u, TypeId$21) && u[TypeId$21] === TypeId$21;
}
/**
* Constructs a `Transformation` from an object with `decode` and `encode`
* `Getter`s. If the input is already a `Transformation`, returns it as-is.
*
* **When to use**
*
* Use when you already have schema getter instances and want to pair them into
* a schema transformation.
* - You want idempotent wrapping (won't double-wrap).
*
* **Details**
*
* - Returns the input unchanged if it is already a `Transformation`.
*
* **Example** (Wrapping existing getters)
*
* ```ts import.meta.vitest
* import { SchemaGetter, SchemaTransformation } from "effect"
*
* const t = SchemaTransformation.makeTransformation({
*   decode: SchemaGetter.transform<number, string>((s) => Number(s)),
*   encode: SchemaGetter.transform<string, number>((n) => String(n))
* })
* t._tag // => "Transformation"
* ```
*
* @see {@link transform} — simpler constructor from pure functions
* @see {@link transformEffect} — constructor from effectful functions
* @see {@link Transformation}
*
* @stability stable
* @category constructors
* @since 3.10.0
*/
const makeTransformation = (options) => {
	if (isTransformation(options)) return options;
	return new Transformation(options.decode, options.encode);
};
const passthrough_ = /*#__PURE__*/ new Transformation(/*#__PURE__*/ passthrough$1(), /*#__PURE__*/ passthrough$1());
function passthrough() {
	return passthrough_;
}
/**
* Decodes a `string` into a `number` and encodes a `number` back to a
* `string`.
*
* **When to use**
*
* Use when you need a schema transformation to parse numeric strings from APIs,
* form data, or URL parameters.
*
* **Details**
*
* Decoding coerces the string to a number like `Number(s)`. Encoding coerces
* the number to a string like `String(n)`. This does not validate that the
* result is finite; combine with `Schema.Finite` or `Schema.Int` for stricter
* checks.
*
* **Example** (Converting a string to a number)
*
* ```ts import.meta.vitest
* import { Schema, SchemaTransformation } from "effect"
*
* const schema = Schema.String.pipe(
*   Schema.decodeTo(Schema.Number, SchemaTransformation.numberFromString)
* )
* Schema.decodeSync(schema)("42") // => 42
* ```
*
* @see {@link bigintFromString}
* @see {@link transform}
*
* @stability stable
* @category converting
* @since 4.0.0
*/
const numberFromString = /*#__PURE__*/ new Transformation(/*#__PURE__*/ Number$3(), /*#__PURE__*/ String$4());
/**
* Decodes a JSON string with `JSON.parse` and encodes a value with
* `JSON.stringify`.
*
* **When to use**
*
* Use when you need a schema transformation to decode JSON stored or
* transmitted as a string, usually before composing with another schema that
* validates the parsed structure.
*
* **Details**
*
* The `reviver` option is passed to `JSON.parse` during decoding. The
* `replacer` and `space` options are passed to `JSON.stringify` during
* encoding. Decode fails with `InvalidValue` for invalid JSON, and encode can
* fail with `InvalidValue` when `JSON.stringify` cannot serialize the value.
*
* **Example** (Parsing JSON)
*
* ```ts import.meta.vitest
* import { Schema, SchemaTransformation } from "effect"
*
* const schema = Schema.String.pipe(
*   Schema.decodeTo(Schema.Unknown, SchemaTransformation.fromJsonString())
* )
* Schema.decodeSync(schema)("{\"ok\":true}") // => { ok: true }
* ```
*
* @see {@link uint8ArrayFromBase64String}
* @see {@link fromFormData}
*
* @stability stable
* @category decoding
* @since 4.0.0
*/
function fromJsonString$1(options) {
	return new Transformation(parseJson$1(options ?? {}), stringifyJson(options));
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/SchemaAST.js
/**
* Represents Effect schemas as runtime trees.
*
* Every `Schema` has an AST made from nodes for declarations, primitives,
* literals, arrays, objects, unions, suspended schemas, checks, annotations,
* encoding links, and parsing context. Most users work with the higher-level
* `Schema` module. Use `SchemaAST` when you need to inspect schema nodes, build
* ASTs programmatically, change encoded or decoded views, collect issues, or
* run low-level schema checks.
*
* @stability stable
* @since 4.0.0
*/
function makeGuard(tag) {
	return (ast) => ast._tag === tag;
}
/**
* Narrows an {@link AST} to {@link Declaration}.
*
* **When to use**
*
* Use to recognize declaration AST nodes before running declaration-specific
* handling.
*
* @see {@link Declaration} for the AST node type narrowed by this guard
*
* @stability stable
* @category guards
* @since 3.10.0
*/
const isDeclaration = /*#__PURE__*/ makeGuard("Declaration");
/**
* Narrows an {@link AST} to {@link Never}.
*
* **When to use**
*
* Use to detect the AST node for a schema that can never match before handling
* other schema variants.
*
* @see {@link Never} for the AST node type narrowed by this guard
* @see {@link never} for the singleton `Never` AST instance
*
* @stability stable
* @category guards
* @since 4.0.0
*/
const isNever = /*#__PURE__*/ makeGuard("Never");
/**
* Narrows an {@link AST} to {@link Literal}.
*
* **When to use**
*
* Use to recognize exact string, number, boolean, or bigint literal AST nodes.
*
* @see {@link Literal} for the AST node type narrowed by this guard
* @see {@link LiteralValue} for the values stored by literal nodes
*
* @stability stable
* @category guards
* @since 3.10.0
*/
const isLiteral = /*#__PURE__*/ makeGuard("Literal");
/**
* Narrows an {@link AST} to {@link UniqueSymbol}.
*
* @stability stable
* @category guards
* @since 3.10.0
*/
const isUniqueSymbol = /*#__PURE__*/ makeGuard("UniqueSymbol");
/**
* Narrows an {@link AST} to {@link Arrays}.
*
* **When to use**
*
* Use to recognize array-like AST nodes before reading their element, rest, or
* mutability metadata.
*
* @see {@link Arrays} for the AST node type narrowed by this guard
*
* @stability stable
* @category guards
* @since 4.0.0
*/
const isArrays = /*#__PURE__*/ makeGuard("Arrays");
/**
* Narrows an {@link AST} to {@link Objects}.
*
* @stability stable
* @category guards
* @since 4.0.0
*/
const isObjects = /*#__PURE__*/ makeGuard("Objects");
/**
* Narrows an {@link AST} to {@link Suspend}.
*
* @stability stable
* @category guards
* @since 3.10.0
*/
const isSuspend = /*#__PURE__*/ makeGuard("Suspend");
/**
* Constructs a {@link Link}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Link = class {
	to;
	transformation;
	constructor(to, transformation) {
		this.to = to;
		this.transformation = transformation;
	}
};
/** @internal */
const defaultParseOptions = {};
/**
* Constructs a {@link Context}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Context = class {
	isOptional;
	isMutable;
	/** Used for constructor default values (e.g. `withConstructorDefault` API) */
	constructorDefault;
	annotations;
	constructor(isOptional, isMutable, constructorDefault = void 0, annotations = void 0) {
		this.isOptional = isOptional;
		this.isMutable = isMutable;
		this.constructorDefault = constructorDefault;
		this.annotations = annotations;
	}
};
const TypeId$20 = "~effect/Schema";
var ASTNodeImpl = class {
	[TypeId$20] = TypeId$20;
	annotations;
	checks;
	encoding;
	context;
	constructor(annotations = void 0, checks = void 0, encoding = void 0, context = void 0) {
		this.annotations = annotations;
		this.checks = checks;
		this.encoding = encoding;
		this.context = context;
	}
	toString() {
		return `<${this._tag}>`;
	}
};
/**
* Constructs a {@link Declaration}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Declaration = class extends ASTNodeImpl {
	_tag = "Declaration";
	typeParameters;
	run;
	encodingChecks;
	/**
	* Parser factory {@link flip} swaps in, so a declaration can behave
	* differently when encoding. `undefined` reuses `run`.
	*/
	encodingRun;
	constructor(typeParameters, run, annotations, checks, encoding, context, encodingChecks, encodingRun) {
		super(annotations, checks, encoding, context);
		this.typeParameters = typeParameters;
		this.run = run;
		this.encodingChecks = encodingChecks;
		this.encodingRun = encodingRun;
	}
	/** @internal */
	getParser() {
		let run;
		return (input, options) => {
			if (input === missing) return missingExit;
			return (run ??= this.run(this.typeParameters))(input, this, options);
		};
	}
	_rebuild(recur, checks, encodingChecks, run, encodingRun) {
		const tps = mapOrSame(this.typeParameters, recur);
		return tps === this.typeParameters && checks === this.checks && encodingChecks === this.encodingChecks && run === this.run && encodingRun === this.encodingRun ? this : new Declaration(tps, run, this.annotations, checks, void 0, this.context, encodingChecks, encodingRun);
	}
	/** @internal */
	recur(recur) {
		return this._rebuild(recur, this.checks, this.encodingChecks, this.run, this.encodingRun);
	}
	/** @internal */
	flip(recur) {
		return this._rebuild(recur, this.encodingChecks, this.checks, this.encodingRun ?? this.run, this.run);
	}
	/** @internal */
	getExpected() {
		const expected = this.annotations?.expected;
		if (typeof expected === "string") return expected;
		return "<Declaration>";
	}
};
/**
* Constructs a {@link Null}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Null$1 = class extends ASTNodeImpl {
	_tag = "Null";
	/** @internal */
	getParser() {
		return fromConst(this, null);
	}
	/** @internal */
	getExpected() {
		return "null";
	}
};
const null_ = /*#__PURE__*/ new Null$1();
/**
* Constructs a {@link Undefined}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Undefined$1 = class extends ASTNodeImpl {
	_tag = "Undefined";
	/** @internal */
	getParser() {
		return fromConst(this, void 0);
	}
	/** @internal */
	toCodecJson() {
		return replaceEncoding(this, [undefinedToNull]);
	}
	/** @internal */
	getExpected() {
		return "undefined";
	}
};
const undefinedToNull = /*#__PURE__*/ new Link(null_, /*#__PURE__*/ new Transformation(/*#__PURE__*/ transform$1(() => void 0), /*#__PURE__*/ transform$1(() => null)));
const undefined_ = /*#__PURE__*/ new Undefined$1();
/**
* Constructs a {@link Unknown}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Unknown$1 = class extends ASTNodeImpl {
	_tag = "Unknown";
	/** @internal */
	getParser() {
		return fromRefinement(this, isUnknown);
	}
	/** @internal */
	getExpected() {
		return "unknown";
	}
};
/**
* Provides the singleton {@link Unknown} AST instance.
*
* **When to use**
*
* Use when you need the reusable AST singleton for a schema node that accepts
* every value while keeping parsed values opaque.
*
* @see {@link any} for the singleton that accepts every value as `any`
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const unknown = /*#__PURE__*/ new Unknown$1();
/**
* Constructs a {@link Literal}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Literal$1 = class extends ASTNodeImpl {
	_tag = "Literal";
	literal;
	constructor(literal, annotations, checks, encoding, context) {
		super(annotations, checks, encoding, context);
		if (typeof literal === "number" && !globalThis.Number.isFinite(literal)) throw new Error(`A numeric literal must be finite, got ${format$1(literal)}`);
		this.literal = literal;
	}
	/** @internal */
	getParser() {
		return fromConst(this, this.literal);
	}
	/** @internal */
	matchPart(s, _options) {
		return s === globalThis.String(this.literal) ? this.literal : void 0;
	}
	/** @internal */
	toCodecJson() {
		return typeof this.literal === "bigint" ? literalToString(this) : this;
	}
	/** @internal */
	toCodecStringTree() {
		return typeof this.literal === "string" ? this : literalToString(this);
	}
	/** @internal */
	getExpected() {
		return typeof this.literal === "string" ? JSON.stringify(this.literal) : globalThis.String(this.literal);
	}
};
function literalToString(ast) {
	const literalAsString = globalThis.String(ast.literal);
	return replaceEncoding(ast, [new Link(new Literal$1(literalAsString), new Transformation(transform$1(() => ast.literal), transform$1(() => literalAsString)))]);
}
/**
* Constructs a {@link String}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const String$3 = class extends ASTNodeImpl {
	_tag = "String";
	/** @internal */
	getParser() {
		return fromRefinement(this, isString$1);
	}
	/** @internal */
	matchPart(s, options) {
		const checks = this.checks;
		return checks && !options.disableChecks && collectIssues(checks, s, void 0, this, options) ? void 0 : s;
	}
	/** @internal */
	getExpected() {
		return "string";
	}
};
/**
* Provides the singleton {@link String} AST instance.
*
* **When to use**
*
* Use as the shared `SchemaAST` node for unconstrained JavaScript strings.
*
* @see {@link String} for the AST node class
* @see {@link isString} for narrowing an AST to a string node
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const string = /*#__PURE__*/ new String$3();
/**
* Constructs a {@link Number}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Number$2 = class extends ASTNodeImpl {
	_tag = "Number";
	/** @internal */
	getParser() {
		return fromRefinement(this, isNumber);
	}
	/** @internal */
	matchKey(s, options) {
		return this._match(isStringNumberRegExp, s, options);
	}
	/** @internal */
	matchPart(s, options) {
		return this._match(isStringFiniteRegExp, s, options);
	}
	_match(regexp, s, options) {
		if (!regexp.test(s)) return void 0;
		const value = globalThis.Number(s);
		if (options.disableChecks || !this.checks) return value;
		return collectIssues(this.checks, value, void 0, this, options) ? void 0 : value;
	}
	/** @internal */
	toCodecJson() {
		if (this.checks && (hasCheck(this.checks, "effect/schema/isFinite") || hasCheck(this.checks, "effect/schema/isInt"))) return this;
		return replaceEncoding(this, [numberToJson]);
	}
	/** @internal */
	toCodecStringTree() {
		if (this.toCodecJson() === this) return replaceEncoding(this, [finiteToString]);
		return replaceEncoding(this, [numberToString]);
	}
	/** @internal */
	getExpected() {
		return "number";
	}
};
function hasCheck(checks, id) {
	return checks.some((check) => check.annotations?.representation?.id === id || check._tag === "FilterGroup" && hasCheck(check.checks, id));
}
/**
* Provides the singleton {@link Number} AST instance.
*
* **When to use**
*
* Use when you need the canonical `SchemaAST` node for schemas that accept any
* JavaScript number value.
*
* @see {@link Number} for the AST node class and serialization behavior
* @see {@link Literal} for exact finite numeric literal AST nodes
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const number = /*#__PURE__*/ new Number$2();
/**
* Constructs a {@link Boolean}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Boolean$2 = class extends ASTNodeImpl {
	_tag = "Boolean";
	/** @internal */
	getParser() {
		return fromRefinement(this, isBoolean);
	}
	/** @internal */
	getExpected() {
		return "boolean";
	}
};
/**
* Provides the singleton {@link Boolean} AST instance.
*
* **When to use**
*
* Use to reuse the standard AST node that accepts either `true` or `false` when
* constructing schema ASTs directly.
*
* @see {@link Boolean} for the AST node class
* @see {@link Literal} for exact boolean literal AST nodes
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const boolean = /*#__PURE__*/ new Boolean$2();
/**
* Constructs a {@link Arrays}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Arrays = class extends ASTNodeImpl {
	_tag = "Arrays";
	isMutable;
	elements;
	rest;
	encodingChecks;
	constructor(isMutable, elements, rest, annotations, checks, encoding, context, encodingChecks) {
		super(annotations, checks, encoding, context);
		this.isMutable = isMutable;
		this.elements = elements;
		this.rest = rest;
		this.encodingChecks = encodingChecks;
		let hasOptional = false;
		for (let i = 0; i < elements.length; i++) if (isOptional(elements[i])) hasOptional = true;
		else if (hasOptional) throw new Error("A required element cannot follow an optional element. ts(1257)");
		if (hasOptional && rest.length > 1) throw new Error("A required element cannot follow an optional element. ts(1257)");
		for (let i = 1; i < rest.length; i++) if (isOptional(rest[i])) throw new Error("An optional element cannot follow a rest element. ts(1266)");
	}
	/** @internal */
	getParser(compile, compileField = compile) {
		const ast = this;
		let elements;
		let rest;
		const elementLen = ast.elements.length;
		const tailLen = Math.max(0, ast.rest.length - 1);
		function getParser(tailThreshold, index) {
			if (index < elementLen) return elements[index];
			else if (index >= tailThreshold) return rest[index - tailThreshold + 1];
			return rest[0];
		}
		const finish = (state) => {
			const { input, len, options } = state;
			if (ast.rest.length === 0 && len > elementLen) for (let i = elementLen; i < len; i++) {
				const unexpected = new UnexpectedKey(ast, input[i], options);
				const issue = new Pointer([i], unexpected);
				if (options.errors === "all") {
					if (state.issues) state.issues.push(issue);
					else state.issues = [issue];
				} else return fail$2(new Composite(ast, [issue], input, options));
			}
			if (state.issues) return fail$2(new Composite(ast, state.issues, input, options));
			return succeed(state.output);
		};
		const parse = (input, options) => {
			const len = input.length;
			const state = {
				ast,
				getParser,
				input,
				len,
				tailThreshold: Math.max(elementLen, len - tailLen),
				output: new globalThis.Array(len),
				issues: void 0,
				options
			};
			const end = ast.rest.length === 0 ? elementLen : Math.max(len, elementLen + tailLen);
			const concurrency = options.concurrency === void 0 ? 1 : resolveConcurrency(options.concurrency);
			const eff = concurrency === 1 ? parseArray(state, input, 0, end) : parseArrayConcurrent(state, input, {
				concurrency,
				end
			});
			if (!eff) return finish(state);
			if (effectIsExit(eff)) return flatMapEager(eff, () => finish(state));
			let first = true;
			return suspend$2(() => {
				if (!first) return parse(input, options);
				first = false;
				return flatMap(eff, () => finish(state));
			});
		};
		return (input, options) => {
			if (input === missing) return missingExit;
			try {
				if (!Array.isArray(input)) return fail$2(new InvalidType(ast, input, options));
				if (!elements) {
					elements = ast.elements.map((ast) => ({
						ast,
						parser: compileField(ast)
					}));
					rest = ast.rest.map((ast) => ({
						ast,
						parser: compileField(ast)
					}));
				}
				return parse(input, options);
			} catch (error) {
				return die(error);
			}
		};
	}
	_rebuild(recur, checks, encodingChecks) {
		const elements = mapOrSame(this.elements, recur);
		const rest = mapOrSame(this.rest, recur);
		return elements === this.elements && rest === this.rest && checks === this.checks && encodingChecks === this.encodingChecks ? this : new Arrays(this.isMutable, elements, rest, this.annotations, checks, void 0, this.context, encodingChecks);
	}
	/** @internal */
	recur(recur) {
		return this._rebuild(recur, this.checks, this.encodingChecks);
	}
	/** @internal */
	flip(recur) {
		return this._rebuild(recur, this.encodingChecks, this.checks);
	}
	/** @internal */
	getExpected() {
		return "array";
	}
};
/** @internal */
function stepArray(s, item, exit, i) {
	if (exit._tag === "Failure") return wrapPropertyKeyIssue(s, s.ast, i, exit);
	const value = exit === sameExit ? item : exit[args];
	if (value !== missing) s.output[i] = value;
	else {
		const p = s.getParser(s.tailThreshold, i);
		if (isOptional(p.ast)) return;
		const issue = new Pointer([i], new MissingKey(p.ast.context?.annotations));
		if (s.options.errors === "all") {
			if (s.issues) s.issues.push(issue);
			else s.issues = [issue];
		} else return fail$3(new Composite(s.ast, [issue], s.input, s.options));
	}
}
const parseArrayOptions = {
	onItem(s, item, i) {
		const value = i < s.len ? item : missing;
		return s.getParser(s.tailThreshold, i).parser(value, s.options);
	},
	step: stepArray
};
/** @internal */
const parseArray = /*#__PURE__*/ iterateEager()(parseArrayOptions);
const parseArrayConcurrent = /*#__PURE__*/ iterateConcurrent()(parseArrayOptions);
const wrapPropertyKeyIssue = (s, ast, key, exit) => {
	if (exit.cause.reasons.length === 0) return exit;
	const issue = getSchemaIssue(exit.cause);
	if (issue === void 0) return failCause$2(map$4(exit.cause, (issue) => new Composite(ast, [new Pointer([key], issue)], s.input, s.options)));
	const pointer = new Pointer([key], issue);
	if (s.options.errors === "all") {
		if (s.issues) s.issues.push(pointer);
		else s.issues = [pointer];
	} else return fail$3(new Composite(ast, [pointer], s.input, s.options));
};
/**
* floating point or integer, with optional exponent
* @internal
*/
const FINITE_PATTERN = "[+-]?\\d*\\.?\\d+(?:[Ee][+-]?\\d+)?";
/**
* Returns the object keys that match the index signature parameter schema.
* @internal
*/
function getIndexSignatureKeys(input, parameter, options = defaultParseOptions) {
	let stringKeys;
	let symbolKeys;
	function go(parameter) {
		switch (parameter._tag) {
			case "String":
			case "TemplateLiteral": return (stringKeys ??= Object.keys(input)).filter((k) => parameter.matchPart(k, options) !== void 0);
			case "Number": return (stringKeys ??= Object.keys(input)).filter((k) => parameter.matchKey(k, options) !== void 0);
			case "Symbol": return (symbolKeys ??= Object.getOwnPropertySymbols(input)).filter((k) => Object.prototype.propertyIsEnumerable.call(input, k) && parameter.matchKey(k, options) !== void 0);
			case "Union": return [...new Set(parameter.types.flatMap(go))];
			default: return [];
		}
	}
	return go(parameterFromPropertyKey(toEncoded(parameter)));
}
/**
* Constructs a {@link PropertySignature}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const PropertySignature = class {
	name;
	type;
	constructor(name, type) {
		this.name = name;
		this.type = type;
	}
};
function isIndexSignatureParameterSide(ast) {
	switch (ast._tag) {
		case "String":
		case "Number":
		case "Symbol":
		case "TemplateLiteral": return true;
		case "Union": return ast.types.every(isIndexSignatureParameterSide);
		default: return false;
	}
}
function isIndexSignatureParameterEncodedSide(ast) {
	const encoded = getLastEncoding(ast);
	switch (encoded._tag) {
		case "String":
		case "Number":
		case "Symbol":
		case "TemplateLiteral": return true;
		case "Union": return encoded.types.every(isIndexSignatureParameterEncodedSide);
		default: return false;
	}
}
function isIndexSignatureParameter(ast) {
	return isIndexSignatureParameterSide(ast) && isIndexSignatureParameterEncodedSide(ast);
}
/**
* Constructs a {@link IndexSignature}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const IndexSignature = class {
	parameter;
	type;
	constructor(parameter, type) {
		if (!isIndexSignatureParameter(parameter)) throw new Error(`Invalid index signature parameter ${parameter._tag}`);
		this.parameter = parameter;
		this.type = type;
		if (isOptional(type) && !containsUndefined(type)) throw new Error("Cannot use `Schema.optionalKey` with index signatures, use `Schema.optional` instead.");
	}
};
/**
* Constructs a {@link Objects}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Objects = class extends ASTNodeImpl {
	_tag = "Objects";
	propertySignatures;
	indexSignatures;
	encodingChecks;
	constructor(propertySignatures, indexSignatures, annotations, checks, encoding, context, encodingChecks) {
		super(annotations, checks, encoding, context);
		this.propertySignatures = propertySignatures;
		this.indexSignatures = indexSignatures;
		this.encodingChecks = encodingChecks;
	}
	/** @internal */
	getParser(compile, compileField = compile) {
		const ast = this;
		const hasProperties = ast.propertySignatures.length;
		const indexCount = ast.indexSignatures.length;
		if (!hasProperties && !indexCount) return fromRefinement(ast, isNotNullish);
		let properties;
		let indexes;
		const compileMembers = () => {
			if (!properties) {
				properties = ast.propertySignatures.map((ps) => ({
					parser: compileField(ps.type),
					name: ps.name,
					type: ps.type
				}));
				indexes = indexCount ? ast.indexSignatures.map((is) => ({
					is,
					parserKey: compile(parameterFromPropertyKey(is.parameter)),
					parserValue: compileField(is.type)
				})) : void 0;
			}
			return properties;
		};
		const makeFallback = () => {
			const expectedKeys = new Set(ast.propertySignatures.map((ps) => typeof ps.name === "number" ? globalThis.String(ps.name) : ps.name));
			const finishIndex = (s, key, k2, inputValue, exitValue) => {
				if (exitValue._tag === "Failure") return wrapPropertyKeyIssue(s, ast, key, exitValue) ?? void_$1;
				const value = exitValue === sameExit ? inputValue : exitValue[args];
				if (k2 !== missing && value !== missing) {
					if (hasProperties && (expectedKeys.has(key) || expectedKeys.has(typeof k2 === "number" ? globalThis.String(k2) : k2))) return void_$1;
					assignProperty(s.out, k2, value);
				}
				return void_$1;
			};
			const parseIndex = (s, key, index, exitKey) => {
				if (!exitKey) {
					const eff = index.parserKey(key, s.options);
					if (!effectIsExit(eff)) return flatMap(exit(eff), (exit) => parseIndex(s, key, index, exit));
					exitKey = eff;
				}
				if (exitKey._tag === "Failure") return wrapPropertyKeyIssue(s, ast, key, exitKey) ?? void_$1;
				const k2 = exitKey === sameExit ? key : exitKey[args];
				const inputValue = s.input[key];
				const result = index.parserValue(inputValue, s.options);
				return effectIsExit(result) ? finishIndex(s, key, k2, inputValue, result) : flatMap(exit(result), (exit) => finishIndex(s, key, k2, inputValue, exit));
			};
			const parseStringIndex = (s, key, index) => {
				const inputValue = s.input[key];
				const result = index.parserValue(inputValue, s.options);
				return effectIsExit(result) ? finishIndex(s, key, key, inputValue, result) : flatMap(exit(result), (exit) => finishIndex(s, key, key, inputValue, exit));
			};
			const parseIndexes = indexCount ? iterateConcurrent()({
				onItem: (s, [key, index]) => index.is.parameter === string ? parseStringIndex(s, key, index) : parseIndex(s, key, index),
				step: (_s, _item, exit) => exit._tag === "Failure" ? exit : void 0
			}) : void 0;
			return fnUntracedEager(function* (input, options) {
				if (input === missing) return missing;
				if (!(typeof input === "object" && input !== null && !Array.isArray(input))) return yield* fail$2(new InvalidType(ast, input, options));
				compileMembers();
				const record = input;
				const out = {};
				const state = {
					ast,
					input: record,
					out,
					issues: void 0,
					options
				};
				const errorsAllOption = options.errors === "all";
				const onExcessPropertyError = options.onExcessProperty === "error";
				const concurrency = options.concurrency === void 0 ? 1 : resolveConcurrency(options.concurrency);
				const indexKeys = indexCount && onExcessPropertyError ? ast.indexSignatures.map((index) => getIndexSignatureKeys(record, index.parameter, options)) : void 0;
				if (onExcessPropertyError) {
					const coveredKeys = indexKeys ? new Set(expectedKeys) : expectedKeys;
					if (indexKeys) for (const keys of indexKeys) for (const key of keys) coveredKeys.add(key);
					const inputKeys = Reflect.ownKeys(record);
					for (let i = 0; i < inputKeys.length; i++) {
						const key = inputKeys[i];
						if (!coveredKeys.has(key) && Object.prototype.propertyIsEnumerable.call(record, key)) {
							const unexpected = new UnexpectedKey(ast, record[key], options);
							const issue = new Pointer([key], unexpected);
							if (errorsAllOption) {
								if (state.issues) state.issues.push(issue);
								else state.issues = [issue];
								continue;
							} else return yield* fail$2(new Composite(ast, [issue], input, options));
						}
					}
				}
				if (hasProperties) {
					const eff = concurrency === 1 ? parseProperties(state, properties) : parsePropertiesConcurrent(state, properties, { concurrency });
					if (eff) yield* eff;
				}
				if (indexCount && concurrency === 1) for (let i = 0; i < indexCount; i++) {
					const index = indexes[i];
					const parse = index.is.parameter === string ? parseStringIndex : parseIndex;
					const keys = indexKeys?.[i] ?? (index.is.parameter === string ? Object.keys(record) : getIndexSignatureKeys(record, index.is.parameter, options));
					for (let j = 0; j < keys.length; j++) {
						const eff = parse(state, keys[j], index);
						if (!effectIsExit(eff)) yield* eff;
						else if (eff._tag === "Failure") return yield* eff;
					}
				}
				else if (parseIndexes) {
					const keyPairs = empty$6();
					for (let i = 0; i < indexCount; i++) {
						const index = indexes[i];
						const keys = indexKeys?.[i] ?? (index.is.parameter === string ? Object.keys(record) : getIndexSignatureKeys(record, index.is.parameter, options));
						for (let j = 0; j < keys.length; j++) keyPairs.push([keys[j], index]);
					}
					const eff = parseIndexes(state, keyPairs, { concurrency });
					if (eff) yield* eff;
				}
				if (state.issues) return yield* fail$2(new Composite(ast, state.issues, input, options));
				return out;
			});
		};
		if (indexCount) return makeFallback();
		let fallback;
		const resume = (state, index, pending) => {
			const property = properties[index];
			return flatMap(exit(pending), (exit) => {
				const terminal = stepProperty(state, property, exit);
				if (terminal) return terminal;
				const done = () => succeed(state.out);
				const eff = parseProperties(state, properties.slice(index + 1));
				return eff ? flatMapEager(eff, done) : done();
			});
		};
		return (input, options) => {
			if (input === missing) return missingExit;
			if (options.errors === "all" || options.onExcessProperty !== void 0 || options.concurrency !== void 0 && resolveConcurrency(options.concurrency) !== 1) return (fallback ??= makeFallback())(input, options);
			if (!(typeof input === "object" && input !== null && !Array.isArray(input))) return fail$2(new InvalidType(ast, input, options));
			const props = compileMembers();
			const record = input;
			const out = {};
			const state = {
				ast,
				input: record,
				out,
				issues: void 0,
				options
			};
			try {
				for (let index = 0; index < props.length; index++) {
					const property = props[index];
					const name = property.name;
					const hasKey = hasPropertySignature(record, name);
					const value = hasKey ? record[name] : missing;
					const exit = property.parser(value, options);
					if (!effectIsExit(exit)) return resume(state, index, exit);
					if (exit === sameExit) {
						if (hasKey) assignProperty(out, name, value);
						continue;
					}
					const terminal = stepProperty(state, property, exit);
					if (terminal) return terminal;
				}
			} catch (error) {
				return die(error);
			}
			return succeed(out);
		};
	}
	_rebuild(recur, recurParameter, checks, encodingChecks) {
		const props = mapOrSame(this.propertySignatures, (ps) => {
			const t = recur(ps.type);
			return t === ps.type ? ps : new PropertySignature(ps.name, t);
		});
		const indexes = mapOrSame(this.indexSignatures, (is) => {
			const p = recurParameter(is.parameter);
			const t = recur(is.type);
			return p === is.parameter && t === is.type ? is : new IndexSignature(p, t);
		});
		return props === this.propertySignatures && indexes === this.indexSignatures && checks === this.checks && encodingChecks === this.encodingChecks ? this : new Objects(props, indexes, this.annotations, checks, void 0, this.context, encodingChecks);
	}
	/** @internal */
	flip(recur) {
		return this._rebuild(recur, recur, this.encodingChecks, this.checks);
	}
	/** @internal */
	recur(recur, recurParameter = recur) {
		return this._rebuild(recur, recurParameter, this.checks, this.encodingChecks);
	}
	/** @internal */
	getExpected() {
		if (this.propertySignatures.length === 0 && this.indexSignatures.length === 0) return "object | array";
		return "object";
	}
};
/** @internal */
function stepProperty(s, p, exit) {
	if (exit._tag === "Failure") return wrapPropertyKeyIssue(s, s.ast, p.name, exit);
	if (exit === sameExit) return;
	const value = exit[args];
	if (value !== missing) {
		assignProperty(s.out, p.name, value);
		return;
	}
	delete s.out[p.name];
	if (!isOptional(p.type)) {
		const issue = new Pointer([p.name], new MissingKey(p.type.context?.annotations));
		if (s.options.errors === "all") {
			if (s.issues) s.issues.push(issue);
			else s.issues = [issue];
			return;
		} else return fail$3(new Composite(s.ast, [issue], s.input, s.options));
	}
}
const parsePropertiesOptions = {
	onItem(s, p) {
		if (!hasPropertySignature(s.input, p.name)) return p.parser(missing, s.options);
		const value = s.input[p.name];
		assignProperty(s.out, p.name, value);
		return p.parser(value, s.options);
	},
	step: stepProperty
};
/** @internal */
const parseProperties = /*#__PURE__*/ iterateEager()(parsePropertiesOptions);
const parsePropertiesConcurrent = /*#__PURE__*/ iterateConcurrent()(parsePropertiesOptions);
function combineChecks(a, b) {
	if (!a) return b;
	if (!b) return a;
	return [...a, ...b];
}
/** @internal */
function struct(fields, checks, annotations) {
	return new Objects(Reflect.ownKeys(fields).map((key) => {
		return new PropertySignature(key, fields[key].ast);
	}), [], annotations, checks);
}
/** @internal */
function getAST(self) {
	return self.ast;
}
/** @internal */
function union(members, options, checks) {
	return new Union$1(members.map(getAST), options, void 0, checks);
}
const toCandidate = /*#__PURE__*/ memoizeIdempotent((ast) => {
	while (true) {
		if (isSuspend(ast)) return unknown;
		const encoding = ast.encoding;
		if (!encoding) return ast.recur?.(toCandidate, identity) ?? ast;
		if (encoding.some((link) => link.transformation._tag === "Middleware" && link.transformation.decode !== identity)) return unknown;
		ast = encoding[encoding.length - 1].to;
	}
});
function getCandidateTypes(ast) {
	switch (ast._tag) {
		case "Null": return ["null"];
		case "Undefined": return ["undefined"];
		case "String":
		case "TemplateLiteral": return ["string"];
		case "Number": return ["number"];
		case "Boolean": return ["boolean"];
		case "Symbol":
		case "UniqueSymbol": return ["symbol"];
		case "BigInt": return ["bigint"];
		case "Arrays": return ["array"];
		case "ObjectKeyword": return [
			"object",
			"array",
			"function"
		];
		case "Objects": return ast.propertySignatures.length || ast.indexSignatures.length ? ["object"] : [
			"string",
			"number",
			"boolean",
			"symbol",
			"bigint",
			"object",
			"array",
			"function"
		];
		case "Enum": return Array.from(new Set(ast.enums.map(([, v]) => typeof v)));
		case "Literal": return [typeof ast.literal];
		case "Union": return Array.from(new Set(ast.types.flatMap(getCandidateTypes)));
		default: return [
			"null",
			"undefined",
			"string",
			"number",
			"boolean",
			"symbol",
			"bigint",
			"object",
			"array",
			"function"
		];
	}
}
/** @internal */
function collectSentinels(ast) {
	switch (ast._tag) {
		default: return [];
		case "Declaration": {
			const s = ast.annotations?.[SENTINELS_ANNOTATION_KEY];
			return Array.isArray(s) ? s : [];
		}
		case "Objects": return ast.propertySignatures.flatMap((ps) => {
			const type = ps.type;
			if (!isOptional(type)) {
				if (isLiteral(type)) return [{
					key: ps.name,
					literal: type.literal
				}];
				if (isUniqueSymbol(type)) return [{
					key: ps.name,
					literal: type.symbol
				}];
			}
			return [];
		});
		case "Arrays": return ast.elements.flatMap((e, i) => {
			if (!isOptional(e)) {
				if (isLiteral(e)) return [{
					key: i,
					literal: e.literal
				}];
				if (isUniqueSymbol(e)) return [{
					key: i,
					literal: e.symbol
				}];
			}
			return [];
		});
		case "Union": {
			if (ast.types.length === 0) return [];
			const members = ast.types.map((type) => collectSentinels(toCandidate(type)));
			return members[0].filter((s) => members.every((sentinels) => sentinels.some((o) => o.key === s.key && o.literal === s.literal)));
		}
		case "Suspend": return collectSentinels(ast.thunk());
	}
}
const candidateIndexCache = /*#__PURE__*/ new WeakMap();
const emptyCandidates = /*#__PURE__*/ Object.freeze([]);
const getRuntimeType = (input) => input === null ? "null" : Array.isArray(input) ? "array" : typeof input;
const hasPropertySignature = (input, key) => key === "__proto__" ? Object.hasOwn(input, key) : key in input;
/** @internal */
function getCandidateIndex(types) {
	let index = candidateIndexCache.get(types);
	if (index) return index;
	let bySentinel;
	let sentinelCandidateCount = 0;
	let otherwise;
	let literalCandidates;
	let onlyLiterals = true;
	const literalOf = [];
	for (let i = 0; i < types.length; i++) {
		const a = types[i];
		const encoded = toCandidate(a);
		if (isNever(encoded)) continue;
		if (isLiteral(encoded) || isUniqueSymbol(encoded)) {
			literalCandidates ??= /* @__PURE__ */ new Map();
			const literal = isLiteral(encoded) ? encoded.literal : encoded.symbol;
			literalOf[i] = literal;
			let arr = literalCandidates.get(literal);
			if (!arr) literalCandidates.set(literal, arr = []);
			arr.push(i);
		} else onlyLiterals = false;
		const sentinels = collectSentinels(encoded);
		if (sentinels.length) {
			bySentinel ??= /* @__PURE__ */ new Map();
			sentinelCandidateCount++;
			for (const { key, literal } of sentinels) {
				let entry = bySentinel.get(key);
				if (!entry) bySentinel.set(key, entry = [/* @__PURE__ */ new Map(), /* @__PURE__ */ new Set()]);
				entry[1].add(i);
				let indexes = entry[0].get(literal);
				if (!indexes) entry[0].set(literal, indexes = /* @__PURE__ */ new Set());
				indexes.add(i);
			}
		} else {
			otherwise ??= {};
			const candidateTypes = getCandidateTypes(encoded);
			for (const t of candidateTypes) (otherwise[t] ??= []).push(i);
		}
	}
	const fallbacks = {};
	const getFallback = (type) => fallbacks[type] ??= Object.freeze(otherwise?.[type] ?? emptyCandidates);
	if (onlyLiterals && literalCandidates) {
		literalCandidates.forEach(Object.freeze);
		index = (input) => literalCandidates.get(input) ?? emptyCandidates;
	} else if (bySentinel?.size === 1 && !otherwise) {
		const [key, [byValue]] = bySentinel.entries().next().value;
		const candidates = /* @__PURE__ */ new Map();
		for (const [literal, indexes] of byValue) candidates.set(literal, Object.freeze(Array.from(indexes)));
		const all = Object.freeze(types.map((_, i) => i));
		index = (input, isConstructor) => {
			if (isObjectKeyword(input)) {
				const value = hasPropertySignature(input, key) ? input[key] : void 0;
				if (value !== void 0) return candidates.get(value) ?? emptyCandidates;
				if (isConstructor) return all;
			}
			return emptyCandidates;
		};
	} else if (bySentinel) {
		let commonSentinel;
		for (const entry of bySentinel) if ((!commonSentinel || entry[1][0].size > commonSentinel[1][0].size) && entry[1][1].size === sentinelCandidateCount) commonSentinel = entry;
		index = (input, isConstructor) => {
			const runtimeType = getRuntimeType(input);
			if (!isObjectKeyword(input)) return getFallback(runtimeType);
			const selected = new Set(otherwise?.[runtimeType]);
			let directKey;
			if (commonSentinel) {
				const [key, [byValue]] = commonSentinel;
				const hasKey = hasPropertySignature(input, key);
				const value = hasKey ? input[key] : void 0;
				if (hasKey && (!isConstructor || value !== void 0)) {
					const match = byValue.get(value);
					if (!match) return getFallback(runtimeType);
					for (const i of match) selected.add(i);
					directKey = key;
				}
			}
			if (directKey === void 0) for (const [key, [byValue, all]] of bySentinel) {
				const hasKey = hasPropertySignature(input, key);
				const value = hasKey ? input[key] : void 0;
				if (hasKey && (!isConstructor || value !== void 0)) {
					const match = byValue.get(value);
					if (match) for (const i of match) selected.add(i);
				} else if (isConstructor) for (const i of all) selected.add(i);
			}
			for (const [key, [byValue, all]] of bySentinel) {
				if (key === directKey) continue;
				const hasKey = hasPropertySignature(input, key);
				const value = hasKey ? input[key] : void 0;
				if (hasKey && (!isConstructor || value !== void 0)) {
					const match = byValue.get(value);
					for (const i of selected) if (all.has(i) && !match?.has(i)) selected.delete(i);
				}
			}
			return Array.from(selected).sort((a, b) => a - b);
		};
	} else index = (input) => {
		const fallback = getFallback(getRuntimeType(input));
		return literalCandidates ? fallback.filter((i) => literalOf[i] === void 0 || literalOf[i] === input) : fallback;
	};
	candidateIndexCache.set(types, index);
	return index;
}
/**
* Constructs a {@link Union}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Union$1 = class extends ASTNodeImpl {
	_tag = "Union";
	types;
	options;
	encodingChecks;
	constructor(types, options, annotations, checks, encoding, context, encodingChecks) {
		super(annotations, checks, encoding, context);
		this.types = types;
		this.options = options;
		this.encodingChecks = encodingChecks;
	}
	/** @internal */
	getParser(compile, compileField) {
		const ast = this;
		const isConstructor = compileField !== void 0;
		const parsers = [];
		const parser = (i) => parsers[i] ??= compile(ast.types[i]);
		let index;
		return (input, options) => {
			if (input === missing) return missingExit;
			const candidates = (index ??= getCandidateIndex(ast.types))(input, isConstructor);
			if (candidates.length === 0) return fail$2(new AnyOf(ast, [], input, options));
			if (candidates.length === 1) {
				const result = parser(candidates[0])(input, options);
				if (result._tag === "Success") return result;
				return effectIsExit(result) ? failSingleUnionCandidate(ast, result.cause, input, options) : catchSingleUnionCandidate(ast, result, input, options);
			}
			return parseUnionCandidates(ast, parser, candidates, input, options);
		};
	}
	_rebuild(recur, checks, encodingChecks) {
		const types = mapOrSame(this.types, recur);
		return types === this.types && checks === this.checks && encodingChecks === this.encodingChecks ? this : new Union$1(types, this.options, this.annotations, checks, void 0, this.context, encodingChecks);
	}
	/** @internal */
	recur(recur) {
		return this._rebuild(recur, this.checks, this.encodingChecks);
	}
	/** @internal */
	flip(recur) {
		return this._rebuild(recur, this.encodingChecks, this.checks);
	}
	/** @internal */
	matchPart(s, options) {
		for (const type of this.types) {
			const out = type.matchPart(s, options);
			if (out !== void 0) return out;
		}
	}
	/** @internal */
	getExpected(getExpected) {
		const expected = this.annotations?.expected;
		if (typeof expected === "string") return expected;
		if (this.types.length === 0) return "never";
		const types = this.types.map((type) => {
			const encoded = toEncoded(type);
			switch (encoded._tag) {
				case "Arrays": {
					const literals = encoded.elements.filter(isLiteral);
					if (literals.length > 0) return `${formatIsMutable(encoded.isMutable)}[ ${literals.map((e) => getExpected(e) + formatIsOptional(e.context?.isOptional)).join(", ")}, ... ]`;
					break;
				}
				case "Objects": {
					const literals = encoded.propertySignatures.filter((ps) => isLiteral(ps.type));
					if (literals.length > 0) return `{ ${literals.map((ps) => `${formatIsMutable(ps.type.context?.isMutable)}${formatPropertyKey(ps.name)}${formatIsOptional(ps.type.context?.isOptional)}: ${getExpected(ps.type)}`).join(", ")}, ... }`;
					break;
				}
			}
			return getExpected(encoded);
		});
		return Array.from(new Set(types)).join(" | ");
	}
};
function failSingleUnionCandidate(ast, cause, input, options) {
	const issue = getSchemaIssue(cause);
	if (!issue) return failCause$2(cause);
	return fail$3(new AnyOf(ast, [issue], input, options));
}
function catchSingleUnionCandidate(ast, result, input, options) {
	return catchCause(result, (cause) => failSingleUnionCandidate(ast, cause, input, options));
}
function parseUnionCandidates(ast, parser, candidates, input, options) {
	const state = {
		ast,
		parser,
		input,
		out: void 0,
		successes: ast.options?.mode === "oneOf" ? [] : void 0,
		issues: void 0,
		options
	};
	const eff = parseUnion(state, candidates);
	if (!eff) {
		if (state.out) return state.out;
		return fail$2(new AnyOf(ast, state.issues ?? [], input, options));
	}
	if (effectIsExit(eff)) return resumeUnion(eff, state);
	let first = true;
	return suspend$2(() => {
		if (!first) return parseUnionCandidates(ast, parser, candidates, input, options);
		first = false;
		return resumeUnion(eff, state);
	});
}
function resumeUnion(eff, state) {
	return flatMapEager(eff, (_) => {
		if (state.out === sameExit) return succeed$1(state.input);
		if (state.out) return state.out;
		return fail$2(new AnyOf(state.ast, state.issues ?? [], state.input, state.options));
	});
}
const parseUnion = /*#__PURE__*/ iterateEager()({
	onItem(s, i) {
		return s.parser(i)(s.input, s.options);
	},
	step(s, i, exit) {
		if (exit._tag === "Failure") {
			const issue = getSchemaIssue(exit.cause);
			if (issue === void 0) return exit;
			if (s.issues) s.issues.push(issue);
			else s.issues = [issue];
		} else {
			if (s.out && s.successes) {
				s.successes.push(s.ast.types[i]);
				return fail$3(new OneOf(s.ast, s.successes, s.input, s.options));
			}
			s.out = exit;
			if (s.successes) s.successes.push(s.ast.types[i]);
			else return void_$1;
		}
	}
});
const nonFiniteLiterals = /*#__PURE__*/ new Union$1([
	/*#__PURE__*/ new Literal$1("Infinity"),
	/*#__PURE__*/ new Literal$1("-Infinity"),
	/*#__PURE__*/ new Literal$1("NaN")
]);
function formatIsMutable(isMutable) {
	return isMutable ? "" : "readonly ";
}
function formatIsOptional(isOptional) {
	return isOptional ? "?" : "";
}
/**
* Constructs a {@link Filter}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const Filter = class extends Class$1 {
	_tag = "Filter";
	run;
	annotations;
	/**
	* Whether the parsing process should be aborted after this check has failed.
	*/
	aborted;
	constructor(run, annotations = void 0, aborted = false) {
		super();
		this.run = run;
		this.annotations = annotations;
		this.aborted = aborted;
	}
	annotate(annotations) {
		return new Filter(this.run, {
			...this.annotations,
			...annotations
		}, this.aborted);
	}
	abort() {
		return new Filter(this.run, this.annotations, true);
	}
	and(other, annotations) {
		return new FilterGroup([this, other], annotations);
	}
};
/**
* Constructs a {@link FilterGroup}.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const FilterGroup = class extends Class$1 {
	_tag = "FilterGroup";
	checks;
	annotations;
	constructor(checks, annotations = void 0) {
		super();
		this.checks = checks;
		this.annotations = annotations;
	}
	annotate(annotations) {
		return new FilterGroup(this.checks, {
			...this.annotations,
			...annotations
		});
	}
	and(other, annotations) {
		return new FilterGroup([this, other], annotations);
	}
};
/** @internal */
function makeFilter$1(filter, annotations, aborted = false) {
	return new Filter((input, ast, options) => normalizeFilterOutput(ast, filter(input, ast, options), input, options), annotations, aborted);
}
/** @internal */
function isFinite(annotations) {
	return makeFilter$1((n) => globalThis.Number.isFinite(n), {
		expected: "a finite number",
		representation: {
			id: "effect/schema/isFinite",
			payload: null
		},
		toJsonSchema: () => ({ type: "number" }),
		toCode: () => ({ runtime: "Schema.isFinite()" }),
		arbitraryConstraint: { number: "finite" },
		...annotations
	});
}
const numberToJson = /*#__PURE__*/ new Link(/*#__PURE__*/ new Union$1([/* @__PURE__ */ appendChecks(number, [/*#__PURE__*/ isFinite()]), nonFiniteLiterals]), /*#__PURE__*/ new Transformation(/*#__PURE__*/ Number$3(), /*#__PURE__*/ transform$1((n) => globalThis.Number.isFinite(n) ? n : globalThis.String(n))));
/**
* Creates a {@link Filter} that validates strings by running `RegExp.test`.
*
* **When to use**
*
* Use when string validation should be represented as a schema `Filter` backed
* by a regular expression.
*
* **Details**
*
* The filter can be used with `Schema.filter` or attached directly to a
* `String` AST node through checks. The regular expression is cloned and its
* `lastIndex` is reset before each test, so global and sticky expressions are
* deterministic and the provided regular expression is not mutated. The
* regular expression source is stored in annotations for serialization and
* arbitrary generation.
*
* **Gotchas**
*
* Arbitrary metadata preserves both `regExp.source` and `regExp.flags`.
* Implementations that cannot consume all flags may still use the source as a
* generation hint because the Schema filter validates every generated value.
* JSON Schema has no way to carry JavaScript regular-expression flags. Unless
* annotations provide `toJsonSchema`, the RegExp constraint is omitted from
* JSON Schema export.
*
* **Example** (Validating an email pattern)
*
* ```ts import.meta.vitest
* import { SchemaAST } from "effect"
*
* const emailFilter = SchemaAST.isPattern(/^[^@]+@[^@]+$/)
* emailFilter.run("alice@example.com", SchemaAST.string, {}) // => undefined
* emailFilter.run("invalid", SchemaAST.string, {})?._tag // => "InvalidValue"
* ```
*
* @see {@link Filter}
* @stability stable
* @category constructors
* @since 4.0.0
*/
function isPattern$1(regExp, annotations) {
	const copy = new globalThis.RegExp(regExp);
	const payload = {
		source: copy.source,
		flags: copy.flags
	};
	return makeFilter$1((s) => {
		copy.lastIndex = 0;
		return copy.test(s);
	}, {
		expected: `a string matching the RegExp ${payload.source}`,
		representation: {
			id: "effect/schema/isPattern",
			payload
		},
		toJsonSchema: () => [{}, true],
		arbitraryConstraint: { patterns: [payload] },
		...annotations
	});
}
const bodyOwners = /*#__PURE__*/ new WeakMap();
function copy$1(ast, changes) {
	const out = Object.assign(Object.create(Object.getPrototypeOf(ast)), ast, changes);
	if (Reflect.ownKeys(changes).every((key) => key === "context" || key === "encoding")) bodyOwners.set(out, getContextOwner(ast));
	return out;
}
/** @internal */
function getContextOwner(ast) {
	const existing = bodyOwners.get(ast);
	if (existing !== void 0) return existing;
	if (ast.encoding === void 0) return ast;
	const owner = Object.assign(Object.create(Object.getPrototypeOf(ast)), ast, { encoding: void 0 });
	bodyOwners.set(ast, owner);
	return owner;
}
/** @internal */
function replaceEncoding(ast, encoding) {
	return ast.encoding === encoding ? ast : copy$1(ast, { encoding });
}
/** @internal */
function replaceContext(ast, context) {
	if (ast.context === context) return ast;
	const owner = getContextOwner(ast);
	if (owner.context === context && owner.encoding === ast.encoding) return owner;
	return copy$1(ast, { context });
}
/** @internal */
function getLastEncoding(ast) {
	return ast.encoding ? getLastEncoding(ast.encoding[ast.encoding.length - 1].to) : ast;
}
/** @internal */
function annotate(ast, annotations) {
	if (ast.checks) {
		const last = ast.checks[ast.checks.length - 1];
		return replaceChecks(ast, append$1(ast.checks.slice(0, -1), last.annotate(annotations)));
	}
	return copy$1(ast, { annotations: {
		...ast.annotations,
		...annotations
	} });
}
/** @internal */
function replaceChecks(ast, checks) {
	if (ast._tag === "Suspend" && checks) throw new Error("Cannot add checks to Suspend");
	if (ast.checks === checks) return ast;
	return copy$1(ast, { checks });
}
/** @internal */
function appendChecks(ast, checks) {
	return replaceChecks(ast, combineChecks(ast.checks, checks));
}
/** @internal */
function mapLink(link, f) {
	const to = f(link.to);
	return to === link.to ? link : new Link(to, link.transformation);
}
function updateLastLink(encoding, f) {
	const links = encoding;
	const last = links[links.length - 1];
	const out = mapLink(last, f);
	return out === last ? encoding : append$1(encoding.slice(0, encoding.length - 1), out);
}
/** @internal */
function applyToLastLink(f) {
	return (ast) => ast.encoding ? replaceEncoding(ast, updateLastLink(ast.encoding, f)) : ast;
}
/** @internal */
function replaceContextLastLink(ast, context) {
	return applyToLastLink((ast) => replaceContext(ast, context))(ast);
}
/** @internal */
function applyToSelfOrLastLinkEncoding(f) {
	function out(ast) {
		return ast.encoding ? replaceEncoding(ast, updateLastLink(ast.encoding, out)) : f(ast);
	}
	return memoize(out);
}
/** @internal */
function applyToSelfOrLastLinkEncodingIdempotent(f, options) {
	function out(ast) {
		if (ast.encoding) {
			const last = ast.encoding[ast.encoding.length - 1];
			return options?.stopAt?.(last) ? ast : replaceEncoding(ast, updateLastLink(ast.encoding, out));
		}
		return f(ast);
	}
	return memoizeIdempotent(out);
}
function appendTransformation(from, transformation, to) {
	const link = new Link(from, transformation);
	return replaceEncoding(to, to.encoding ? [...to.encoding, link] : [link]);
}
function mapOrSame(as, f) {
	let out;
	for (let i = 0; i < as.length; i++) {
		const a = as[i];
		const fa = f(a);
		if (out) out[i] = fa;
		else if (fa !== a) {
			out = new Array(as.length);
			for (let j = 0; j < i; j++) out[j] = as[j];
			out[i] = fa;
		}
	}
	return out ?? as;
}
/** @internal */
function annotateKey(ast, annotations) {
	return replaceContext(ast, ast.context ? new Context(ast.context.isOptional, ast.context.isMutable, ast.context.constructorDefault, {
		...ast.context.annotations,
		...annotations
	}) : new Context(false, false, void 0, annotations));
}
/** @internal */
const optionalKey = /*#__PURE__*/ memoizeIdempotent((ast) => {
	const context = ast.context ? ast.context.isOptional === false ? new Context(true, ast.context.isMutable, ast.context.constructorDefault, ast.context.annotations) : ast.context : new Context(true, false);
	return optionalKeyLastLink(replaceContext(ast, context));
});
const optionalKeyLastLink = /*#__PURE__*/ applyToLastLink(optionalKey);
/** @internal */
const optional$1 = /*#__PURE__*/ memoize((ast) => optionalKey(new Union$1([ast, undefined_])));
/**
* Attaches a `Transformation` to the `to` AST, making it decode from the
* `from` AST and encode back to it.
*
* **Details**
*
* This is the low-level primitive behind `Schema.decodeTo`. It appends a
* {@link Link} to the `to` node's encoding chain.
*
* - Returns a new AST with the same type as `to`.
*
* @see {@link Link}
* @see {@link Encoding}
* @see {@link flip}
* @stability stable
* @category transforming
* @since 4.0.0
*/
function decodeTo$1(from, to, transformation) {
	return appendTransformation(from, transformation, to);
}
function parseParameter(ast) {
	const literals = [];
	const parameters = [];
	function go(ast) {
		switch (ast._tag) {
			case "Literal":
				if (isPropertyKey(ast.literal) && !literals.includes(ast.literal)) literals.push(ast.literal);
				return;
			case "UniqueSymbol":
				if (!literals.includes(ast.symbol)) literals.push(ast.symbol);
				return;
			case "Never": return;
			case "Union":
				for (let i = 0; i < ast.types.length; i++) go(ast.types[i]);
				return;
			default: parameters.push(ast);
		}
	}
	go(ast);
	return {
		literals,
		parameters
	};
}
/** @internal */
function record(key, value) {
	const { literals, parameters: indexSignatures } = parseParameter(key);
	return new Objects(literals.map((literal) => new PropertySignature(literal, value)), indexSignatures.map((parameter) => new IndexSignature(parameter, value)));
}
/**
* Returns `true` if the AST node represents an optional property.
*
* **Details**
*
* Checks `ast.context?.isOptional`. Defaults to `false` when no
* {@link Context} is set.
*
* @see `Schema.optionalKey`
* @see {@link Context}
* @stability stable
* @category predicates
* @since 4.0.0
*/
function isOptional(ast) {
	return ast.context?.isOptional ?? false;
}
function isStructuralCheck(check) {
	return check.annotations?.["~structural"] === true || check._tag === "FilterGroup" && check.checks.every(isStructuralCheck);
}
function extractStructuralChecks(checks) {
	function extract(check) {
		if (isStructuralCheck(check)) return [check];
		return check._tag === "FilterGroup" ? check.checks.flatMap(extract) : [];
	}
	const out = checks.flatMap(extract);
	return isArrayNonEmpty(out) ? out : void 0;
}
function canPreserveEncodingChecks(ast) {
	let preserve = true;
	function visit(child) {
		preserve = preserve && !child.encoding && !isSuspend(child);
		if (preserve && "recur" in child) child.recur(visit);
		return child;
	}
	if ("recur" in ast) ast.recur(visit);
	return preserve;
}
/**
* Strips all encoding transformations from an AST, returning the decoded
* (type-level) representation.
*
* **Details**
*
* - Memoized: same input reference → same output reference.
* - Recursively walks into composite nodes ({@link Arrays}, {@link Objects},
*   {@link Union}, {@link Suspend}).
*
* **Example** (Getting the type AST)
*
* ```ts import.meta.vitest
* import { Schema, SchemaAST } from "effect"
*
* const schema = Schema.NumberFromString
* const typeAst = SchemaAST.toType(schema.ast)
* typeAst._tag // => "Number"
* ```
*
* @see {@link toEncoded}
* @see {@link flip}
* @stability stable
* @category transforming
* @since 4.0.0
*/
const toType = /*#__PURE__*/ memoizeIdempotent((ast) => {
	const owner = getContextOwner(ast);
	if (owner !== ast) {
		const type = toType(owner);
		return type === owner && ast.encoding === void 0 ? ast : replaceContext(type, ast.context);
	}
	const type = "recur" in ast ? ast.recur(toType) : ast;
	if ("encodingChecks" in type && type.encodingChecks) {
		const checks = canPreserveEncodingChecks(ast) ? type.encodingChecks : isArrays(type) || isObjects(type) || isDeclaration(type) && type.typeParameters.length > 0 ? extractStructuralChecks(type.encodingChecks) : void 0;
		return copy$1(type, {
			encodingChecks: void 0,
			checks: combineChecks(type.checks, checks)
		});
	}
	return type;
});
/**
* Returns the encoded (wire-format) AST by flipping and then stripping
* encodings.
*
* **Details**
*
* Equivalent to `toType(flip(ast))`. This gives you the AST that describes
* the shape of the serialized/encoded data.
*
* - Memoized: same input reference → same output reference.
*
* **Example** (Getting the encoded AST)
*
* ```ts import.meta.vitest
* import { Schema, SchemaAST } from "effect"
*
* const schema = Schema.NumberFromString
* const encodedAst = SchemaAST.toEncoded(schema.ast)
* encodedAst._tag // => "String"
* ```
*
* @see {@link toType}
* @see {@link flip}
* @stability stable
* @category transforming
* @since 4.0.0
*/
const toEncoded = /*#__PURE__*/ memoizeIdempotent((ast) => {
	return toType(flip(ast));
});
function flipEncoding(ast, encoding) {
	const links = encoding;
	const len = links.length;
	const last = links[len - 1];
	const ls = [new Link(flip(replaceEncoding(ast, void 0)), links[0].transformation.flip())];
	for (let i = 1; i < len; i++) ls.unshift(new Link(flip(links[i - 1].to), links[i].transformation.flip()));
	const to = flip(last.to);
	if (to.encoding) return replaceEncoding(to, [...to.encoding, ...ls]);
	else return replaceEncoding(to, ls);
}
/**
* Swaps the decode and encode directions of an AST's {@link Encoding} chain.
*
* **Details**
*
* After flipping, what was decoding becomes encoding and vice versa. This is
* the core operation behind `Schema.encode` — encoding a value is decoding
* with a flipped SchemaAST.
*
* - Memoized: same input reference → same output reference.
* - Recursively walks composite nodes.
*
* @see {@link toType}
* @see {@link toEncoded}
* @stability stable
* @category transforming
* @since 4.0.0
*/
const flip = /*#__PURE__*/ memoize((ast) => {
	if (ast.encoding) return flipEncoding(ast, ast.encoding);
	const owner = getContextOwner(ast);
	if (owner !== ast) {
		const flipped = flip(owner);
		return flipped === owner ? ast : replaceContext(flipped, ast.context);
	}
	return "flip" in ast ? ast.flip(flip) : "recur" in ast ? ast.recur(flip) : ast;
});
/** @internal */
function containsUndefined(ast) {
	switch (ast._tag) {
		case "Undefined": return true;
		case "Union": return ast.types.some(containsUndefined);
		default: return false;
	}
}
function fromConst(ast, value) {
	const succeed$8 = value === 0 ? sameExit : succeed(value);
	return (input, options) => {
		if (input === missing) return missingExit;
		if (input === value) return succeed$8;
		return fail$2(new InvalidType(ast, input, options));
	};
}
function fromRefinement(ast, refinement) {
	return (input, options) => {
		if (input === missing) return missingExit;
		if (refinement(input)) return sameExit;
		return fail$2(new InvalidType(ast, input, options));
	};
}
/** @internal */
const parameterFromPropertyKey = /*#__PURE__*/ applyToSelfOrLastLinkEncodingIdempotent((ast) => {
	switch (ast._tag) {
		default: return ast;
		case "Number": return ast.toCodecStringTree();
		case "Union": return ast.recur(parameterFromPropertyKey);
	}
});
/** @internal */
const parameterFromString = /*#__PURE__*/ applyToSelfOrLastLinkEncodingIdempotent((ast) => {
	switch (ast._tag) {
		default: return ast;
		case "Symbol":
		case "UniqueSymbol": return ast.toCodecStringTree();
		case "Union": return ast.recur(parameterFromString);
	}
});
const isStringFiniteRegExp = /*#__PURE__*/ new globalThis.RegExp(`^${FINITE_PATTERN}$`);
const isStringNumberRegExp = /*#__PURE__*/ new globalThis.RegExp(`^(?:${FINITE_PATTERN}|Infinity|-Infinity|NaN)$`);
/** @internal */
function isStringFinite(annotations) {
	return isPattern$1(isStringFiniteRegExp, {
		expected: "a string representing a finite number",
		representation: {
			id: "effect/schema/isStringFinite",
			payload: null
		},
		toJsonSchema: () => ({ pattern: isStringFiniteRegExp.source }),
		...annotations
	});
}
const finiteString = /*#__PURE__*/ appendChecks(string, [/*#__PURE__*/ isStringFinite()]);
const finiteToString = /*#__PURE__*/ new Link(finiteString, numberFromString);
const numberToString = /*#__PURE__*/ new Link(/*#__PURE__*/ new Union$1([finiteString, nonFiniteLiterals]), numberFromString);
/** @internal */
function collectIssues(checks, value, issues, ast, options) {
	for (let i = 0; i < checks.length; i++) {
		const check = checks[i];
		if (check._tag === "FilterGroup") {
			issues = collectIssues(check.checks, value, issues, ast, options);
			if (issues && (options.errors !== "all" || issues[issues.length - 1].filter.aborted)) return issues;
		} else {
			const issue = check.run(value, ast, options);
			if (issue) {
				const filter = new Filter$1(check, issue, value, options);
				if (issues) issues.push(filter);
				else issues = [filter];
				if (options.errors !== "all" || check.aborted) return issues;
			}
		}
	}
	return issues;
}
/** @internal */
function getConstructorDescriptor(ast) {
	if (!isDeclaration(ast)) return void 0;
	const getDescriptor = ast.annotations?.[CONSTRUCTOR_ANNOTATION_KEY];
	return isFunction(getDescriptor) ? getDescriptor(ast.typeParameters) : void 0;
}
function isStringTreeLeaf(u) {
	return u === void 0 || typeof u === "string";
}
function isTree(u, isLeaf) {
	const cache = /* @__PURE__ */ new WeakMap();
	const stack = [];
	outer: while (true) {
		if (typeof u !== "object" || u === null) {
			if (!isLeaf(u)) return false;
		} else {
			const value = u;
			const cached = cache.get(value);
			if (cached === false) return false;
			if (cached === void 0) {
				const isArray = Array.isArray(value);
				if (!isArray) {
					const prototype = Object.getPrototypeOf(value);
					if (prototype !== null && prototype !== Object.prototype && Object.getPrototypeOf(prototype) !== null) return false;
				}
				cache.set(value, false);
				stack.push({
					value,
					keys: isArray ? value.length : Object.keys(value),
					index: 0
				});
			}
		}
		while (stack.length > 0) {
			const frame = stack[stack.length - 1];
			const keys = frame.keys;
			if (typeof keys === "number") {
				if (frame.index < keys) {
					u = frame.value[frame.index++];
					continue outer;
				}
			} else if (frame.index < keys.length) {
				u = frame.value[keys[frame.index++]];
				continue outer;
			}
			cache.set(frame.value, true);
			stack.pop();
		}
		return true;
	}
}
/**
* Returns true if the value is a StringTree value.
*
* When a cyclic reference is detected, returns false.
*
* @internal
*/
function isStringTree(u) {
	return isTree(u, isStringTreeLeaf);
}
/** @internal */
const unknownToStringTree = /*#__PURE__*/ new Link(/* @__PURE__ */ new Declaration([], () => (input, ast, options) => isStringTree(input) ? sameExit : fail$2(new InvalidType(ast, input, options)), {
	expected: "StringTree",
	toCodecStringTree: () => void 0
}), /*#__PURE__*/ passthrough());
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/schema/interpreter.js
const flatMapTransformation = (result, current, f) => result === sameExit ? f(current) : flatMapEager(result, f);
function compileTransformation(transformation) {
	if (transformation._tag === "Middleware") return (result, current, options) => {
		const transformed = result === sameExit ? transformation.decode(succeed(toOption(current)), options) : transformation.decode(mapEager(result, toOption), options);
		return fromOptionalEffect(transformed);
	};
	const getter = transformation.decode;
	switch (getter._tag) {
		case "Passthrough": return (result, current) => result === sameExit ? succeed(current) : result;
		case "Transform": {
			const transform = (value) => value === missing ? missingExit : succeed(getter.transform(value));
			return (result, current) => flatMapTransformation(result, current, transform);
		}
		case "TransformOptional": {
			const transform = (value) => fromOptionExit(getter.transform(toOption(value)));
			return (result, current) => flatMapTransformation(result, current, transform);
		}
		case "TransformEffect": return (result, current, options) => flatMapTransformation(result, current, (value) => value === missing ? missingExit : getter.transform(value, options));
		case "TransformOptionalEffect": return (result, current, options) => flatMapTransformation(result, current, (value) => fromOptionalEffect(getter.transform(toOption(value), options)));
	}
}
const fromOptionalEffect = (effect) => flatMapEager(effect, fromOptionExit);
/** @internal */
const wrapEncoding = (ast, input, options, effect) => catchCause(effect, (cause) => failCauseSync(() => map$4(cause, (issue) => new Encoding(ast, issue, input, options))));
function makeConstructorParser(descriptor, compile) {
	const transform = compileTransformation(descriptor.link.transformation);
	let sourceParser;
	return (input, options) => {
		if (input === missing) return missingExit;
		if (descriptor.isConstructed(input)) return sameExit;
		const result = (sourceParser ??= compile(descriptor.link.to))(input, options);
		return transform(result, input, options);
	};
}
function withDefault$1(ast, parser) {
	const defaultValue = ast.context.constructorDefault;
	return (input, options) => {
		if (input !== missing && input !== void 0) return parser(input, options);
		const result = defaultValue;
		if (effectIsExit(result) && result._tag === "Success") {
			const local = parser(result[args], options);
			return local === sameExit ? result : local;
		}
		return flatMapEager(wrapEncoding(ast, input, options, result), (value) => {
			const local = parser(value, options);
			return local === sameExit ? succeed(value) : local;
		});
	};
}
/** @internal */
function compileField(ast, compile) {
	const parser = compile(ast);
	return ast.context?.constructorDefault === void 0 ? parser : withDefault$1(ast, parser);
}
/** @internal */
function compile(ast, compile, compileField, base, specialize) {
	if (ast._tag === "Declaration") for (const parameter of ast.typeParameters) compile(parameter);
	const descriptor = compileField ? getConstructorDescriptor(ast) : void 0;
	const parser = descriptor ? makeConstructorParser(descriptor, compile) : base ?? ast.getParser(compile, compileField);
	const checks = ast.checks;
	const links = ast.encoding;
	const transformations = links?.map((link) => compileTransformation(link.transformation));
	const encodingChecks = ast.encodingChecks;
	if (!links && !checks && !encodingChecks) return parser;
	let encodingParsers;
	const parseChecks = (input, options) => {
		let result = parser(input, options);
		if (encodingChecks && !options.disableChecks) {
			if (effectIsExit(result)) {
				if (result._tag === "Success") {
					const output = result === sameExit ? input : result[args];
					if (input !== missing && output !== missing) {
						const issues = collectIssues(encodingChecks, input, void 0, ast, options);
						if (issues) result = fail$2(new Composite(ast, issues, input, options));
					}
				}
			} else result = flatMap(result, (value) => {
				if (input !== missing && value !== missing) {
					const issues = collectIssues(encodingChecks, input, void 0, ast, options);
					if (issues) return fail$2(new Composite(ast, issues, input, options));
				}
				return succeed$1(value);
			});
		}
		if (checks && !options.disableChecks) {
			if (effectIsExit(result)) {
				if (result._tag === "Success") {
					const value = result === sameExit ? input : result[args];
					if (value === missing) return result;
					const issues = collectIssues(checks, value, void 0, ast, options);
					if (issues) result = fail$2(new Composite(ast, issues, value, options));
				}
			} else result = flatMap(result, (value) => {
				if (value !== missing) {
					const issues = collectIssues(checks, value, void 0, ast, options);
					if (issues) return fail$2(new Composite(ast, issues, value, options));
				}
				return succeed$1(value);
			});
		}
		return result;
	};
	const parseLocal = specialize === void 0 ? parseChecks : specialize(parseChecks);
	if (!links) return parseLocal;
	return (input, options) => {
		const parsers = encodingParsers ??= links.map((link) => compile(link.to));
		let current = input;
		let result = parsers[parsers.length - 1](input, options);
		for (let i = links.length - 1; i >= 0; i--) {
			result = transformations[i](result, current, options);
			if (i !== 0) {
				const next = parsers[i - 1];
				if (result._tag === "Success") {
					current = result[args];
					result = next(current, options);
				} else result = flatMapEager(result, (value) => {
					const nextResult = next(value, options);
					return nextResult === sameExit ? succeed(value) : nextResult;
				});
			}
		}
		if (result._tag === "Success") {
			const value = result[args];
			const local = parseLocal(value, options);
			return local === sameExit ? result : local;
		}
		result = wrapEncoding(ast, input, options, result);
		return flatMapEager(result, (value) => {
			const local = parseLocal(value, options);
			return local === sameExit ? succeed(value) : local;
		});
	};
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/schema/compilerRegistry.js
/** @internal */
const invalid$1 = /*#__PURE__*/ Symbol();
const cache = /*#__PURE__*/ new WeakMap();
const decodeChild = (ast) => resolve(ast).parser;
const makeChild = (ast) => resolve(ast).makeEffect;
const makeField = (ast) => compileField(ast, makeChild);
var InterpretedEntry = class {
	ast;
	constructor(ast) {
		this.ast = ast;
	}
	get decodeEffect() {
		return this.cachedDecodeEffect ??= compile(this.ast, decodeChild);
	}
	get parser() {
		return this.decodeEffect;
	}
	get makeEffect() {
		return this.cachedMakeEffect ??= compile(this.ast, makeChild, makeField);
	}
};
/** @internal */
function resolve(ast) {
	const cached = cache.get(ast);
	if (cached !== void 0) return cached;
	const entry = new InterpretedEntry(ast);
	cache.set(ast, entry);
	return entry;
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/SchemaParser.js
/**
* Runs schemas against real values.
*
* Schema parsers construct values from schema input, check whether a value
* matches a schema, decode encoded input, and encode decoded values back to
* their external form. This module exposes those operations through several
* result styles, including `Effect`, `Promise`, `Exit`, `Option`, `Result`, and
* synchronous functions that throw. It also contains the lower-level runner that
* walks a schema AST and reports schema failures as `SchemaIssue.Issue` values.
*
* @stability stable
* @since 4.0.0
*/
/**
* Creates an effectful maker for the schema's decoded type side.
*
* **When to use**
*
* Use to construct decoded schema values in `Effect` while preserving
* construction failures as `SchemaIssue.Issue` values in the error channel.
*
* **Details**
*
* The returned function accepts constructor input, applies constructor defaults,
* runs type-side validation unless checks are disabled, and fails with a
* `SchemaIssue.Issue` when construction fails.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
function makeEffect(schema) {
	const ast = schema.ast;
	let parser;
	return (input, options) => {
		return (parser ??= runWithCompiler(constructorCompiler, toType(ast)))(input, options?.disableChecks ? options?.parseOptions ? {
			...options.parseOptions,
			disableChecks: true
		} : { disableChecks: true } : options?.parseOptions);
	};
}
/**
* Creates a synchronous maker that returns `Option.some` with the constructed
* value on success, or `Option.none` when construction fails with schema issues.
*
* **When to use**
*
* Use when you need to validate schema constructor input and only care whether
* construction succeeds, without exposing `SchemaIssue.Issue` details.
*
* **Gotchas**
*
* Only causes made entirely of schema issues are converted to `Option.none`.
* Causes that contain defects, interruptions, or asynchronous work at this
* synchronous boundary throw an `Error` whose cause is the underlying `Cause`.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
function makeOption(schema) {
	const parser = makeEffect(schema);
	return (input, options) => {
		const exit = runSyncExit(parser(input, options));
		if (isSuccess(exit)) return some(exit.value);
		getSchemaIssueOrThrow(exit.cause, "Option adapter can only return none for schema issues");
		return none();
	};
}
/**
* Creates a synchronous maker for the schema's decoded type side.
*
* **When to use**
*
* Use to construct decoded schema values synchronously when invalid input
* should throw an `Error` whose cause is `SchemaIssue.Issue`.
*
* **Details**
*
* The returned function constructs a value from constructor input and throws an
* `Error` with the `SchemaIssue.Issue` in its `cause` when construction fails.
* Schema validation failures use the generic message `"Schema validation failed"`.
* Format the `cause` explicitly with `SchemaIssue.makeFormatterDefault()` when
* human-readable details are needed.
*
* **Gotchas**
*
* Causes that contain defects, interruptions, or asynchronous work at this
* synchronous boundary throw an `Error` whose cause is the underlying `Cause`,
* instead of being converted to a schema validation error.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
function make$18(schema) {
	return makeConstructorSync(toType(schema.ast));
}
function makeIs(ast) {
	{
		const parser = asExit(run$4(ast));
		return (input) => {
			const exit = parser(input, defaultParseOptions);
			if (isSuccess(exit)) return true;
			getSchemaIssueOrThrow(exit.cause, "Type guard adapter can only return false for schema issues");
			return false;
		};
	}
}
/** @internal */
function _is(ast) {
	const typeAST = toType(ast);
	let guard = (input) => {
		guard = makeIs(typeAST);
		return guard(input);
	};
	return (input) => {
		return guard(input);
	};
}
/**
* Creates an effectful decoder for `unknown` input.
*
* **When to use**
*
* Use when you need to decode untyped boundary input in an `Effect` whose
* failure channel is `SchemaIssue.Issue`, while preserving transformations
* and service requirements.
*
* **Details**
*
* The returned function succeeds with the schema's decoded `Type` or fails with a
* `SchemaIssue.Issue`. Decoding service requirements are preserved in the returned
* `Effect`. Parse options may be provided when creating the decoder and overridden
* when applying it.
*
* @see {@link decodeEffect} for input already typed as the schema's `Encoded` type
*
* @stability stable
* @category decoding
* @since 4.0.0
*/
function decodeUnknownEffect(schema, options) {
	const parser = run$4(schema.ast);
	return options === void 0 ? parser : (input, overrideOptions) => parser(input, mergeParseOptions(options, overrideOptions));
}
/** @internal */
function decodeUnknownOption$1(schema, options) {
	return asOption(decodeUnknownEffect(schema, options));
}
/** @internal */
const decodeOption$1 = decodeUnknownOption$1;
/**
* Creates a decoder for `unknown` input that reports failure safely as a
* `Result`.
*
* **When to use**
*
* Use when decoding untyped boundary input and you want `SchemaIssue.Issue`
* failures returned as data in a `Result`.
*
* **Details**
*
* The returned function produces `Result.succeed` with the decoded `Type` on
* success or `Result.fail` with a `SchemaIssue.Issue` on decoding failure.
*
* **Gotchas**
*
* This adapter runs synchronously. Causes made entirely of schema issues become
* `Result.fail`, but causes that contain defects, interruptions, or asynchronous
* work at this synchronous boundary throw instead.
*
* @see {@link decodeResult} for input already typed as the schema's `Encoded` type
* @see {@link decodeUnknownEffect} for effectful or service-requiring decoding
*
* @stability stable
* @category decoding
* @since 4.0.0
*/
function decodeUnknownResult$1(schema, options) {
	return asResult(decodeUnknownEffect(schema, options));
}
const mergeParseOptions = (options, overrideOptions) => overrideOptions ? {
	...options,
	...overrideOptions
} : options;
const getValue = (value) => {
	if (value === missing) return fail$2(new InvalidValue());
	return succeed$1(value);
};
/** @internal */
function run$4(ast) {
	return runWithCompiler(normalCompiler, ast);
}
function parserResult(result, input) {
	if (result === sameExit) return succeed$1(input);
	if (!effectIsExit(result)) return flatMapEager(result, getValue);
	return result[args] === missing ? getValue(missing) : result;
}
function runWithCompiler(compiler, ast) {
	let parser;
	return (input, options) => {
		const result = (parser ??= compiler(ast))(input, options ?? defaultParseOptions);
		if (result === sameExit) return succeed$1(input);
		if (!effectIsExit(result)) return flatMapEager(result, getValue);
		return result[args] === missing ? getValue(missing) : result;
	};
}
function asExit(parser) {
	return (input, options) => runSyncExit(parser(input, options));
}
/** @internal */
function asOption(parser) {
	const parserExit = asExit(parser);
	return (input, options) => {
		const exit = parserExit(input, options);
		if (isSuccess(exit)) return some(exit.value);
		getSchemaIssueOrThrow(exit.cause, "Option adapter can only return none for schema issues");
		return none();
	};
}
function asResult(parser) {
	const parserExit = asExit(parser);
	return (input, options) => {
		const exit = parserExit(input, options);
		if (isSuccess(exit)) return succeed$6(exit.value);
		return fail$6(getSchemaIssueOrThrow(exit.cause, "Result adapter can only return schema issues"));
	};
}
function runSync(effect, message) {
	const exit = runSyncExit(effect);
	if (isSuccess(exit)) return exit.value;
	const issue = getSchemaIssueOrThrow(exit.cause, message);
	throw new Error("Schema validation failed", { cause: issue });
}
function makeConstructorSync(ast) {
	let entry;
	let parser;
	return (input, options) => {
		entry ??= resolve(ast);
		const parseOptions = options?.disableChecks ? options.parseOptions ? {
			...options.parseOptions,
			disableChecks: true
		} : { disableChecks: true } : options?.parseOptions ?? defaultParseOptions;
		const make = entry.make;
		if (make !== void 0 && input !== missing) {
			let output;
			try {
				output = make(input, parseOptions);
			} catch (error) {
				getSchemaIssueOrThrow(die$1(error), "Constructor adapter can only throw schema issues");
				throw error;
			}
			if (output !== invalid$1 && output !== missing) return output;
		}
		return runSync(parserResult((parser ??= entry.makeEffect)(input, parseOptions), input), "Constructor adapter can only throw schema issues");
	};
}
const normalCompiler = (ast) => resolve(ast).parser;
const constructorCompiler = (ast) => resolve(ast).makeEffect;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/schema/make.js
/** @internal */
const TypeId$19 = "~effect/Schema/Schema";
const RebuildOptions = /*#__PURE__*/ Symbol();
const SchemaProto = {
	[TypeId$19]: TypeId$19,
	get make() {
		const value = make$18(this);
		Object.defineProperty(this, "make", {
			value,
			enumerable: true
		});
		return value;
	},
	get makeEffect() {
		const value = makeEffect(this);
		Object.defineProperty(this, "makeEffect", {
			value,
			enumerable: true
		});
		return value;
	},
	get makeOption() {
		const value = makeOption(this);
		Object.defineProperty(this, "makeOption", {
			value,
			enumerable: true
		});
		return value;
	},
	pipe() {
		return pipeArguments(this, arguments);
	},
	annotate(annotations) {
		return this.rebuild(annotate(this.ast, annotations));
	},
	annotateKey(annotations) {
		return this.rebuild(annotateKey(this.ast, annotations));
	},
	check(...checks) {
		return this.rebuild(appendChecks(this.ast, checks));
	},
	rebuild(ast) {
		return make$17(ast, this[RebuildOptions]);
	}
};
/** @internal */
function make$17(ast, options) {
	function Schema() {}
	const self = Object.setPrototypeOf(Schema, SchemaProto);
	if (options && (Object.hasOwn(options, "name") || Object.hasOwn(options, "length") || Object.hasOwn(options, "__proto__"))) Object.defineProperties(self, Object.getOwnPropertyDescriptors({ ...options }));
	else Object.assign(self, options);
	self[RebuildOptions] = options;
	self.ast = ast;
	return self;
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/schema/toCodec.js
function withoutConstructorDefault(context) {
	return context.constructorDefault === void 0 ? context : new Context(context.isOptional, context.isMutable, void 0, context.annotations);
}
function validateCanonicalObjectPropertyNames(ast) {
	if (ast.propertySignatures.some((ps) => typeof ps.name !== "string")) throw new globalThis.Error("Objects property names must be strings", { cause: ast });
}
function makeReorder(getPriority) {
	return (types) => {
		const sortedTypes = [...types].sort((a, b) => getPriority(toEncoded(a)) - getPriority(toEncoded(b)));
		if (!sortedTypes.some((ast, index) => ast !== types[index])) return types;
		return sortedTypes;
	};
}
/** @internal */
function toCodecStringTree$1(schema) {
	return make$17(toCodecStringTreeAST(schema.ast), { schema });
}
const toStringTreeReorder = /*#__PURE__*/ makeReorder((ast) => {
	switch (ast._tag) {
		case "Null":
		case "Boolean":
		case "Number":
		case "BigInt":
		case "Symbol":
		case "UniqueSymbol": return 0;
		default: return 1;
	}
});
function toCodecStringTreeASTStep(ast, recur, onMissingAnnotation) {
	switch (ast._tag) {
		case "Declaration": {
			const typeParameters = ast.typeParameters.map((tp) => make$17(recur(toEncoded(tp))));
			const getStringTreeLink = ast.annotations?.toCodecStringTree;
			if (isFunction(getStringTreeLink)) {
				const link = getStringTreeLink(typeParameters);
				if (link === void 0) return ast;
				return replaceEncoding(ast, [mapLink(link, recur)]);
			}
			const getJsonLink = ast.annotations?.toCodecJson;
			const jsonLink = isFunction(getJsonLink) ? getJsonLink(typeParameters) : void 0;
			const getLink = jsonLink === void 0 ? ast.annotations?.toCodec : void 0;
			const link = jsonLink ?? (isFunction(getLink) ? getLink(typeParameters) : void 0);
			return link === void 0 ? onMissingAnnotation(ast) : replaceEncoding(ast, [mapLink(link, recur)]);
		}
		case "Null": return replaceEncoding(ast, [nullToString]);
		case "Boolean": return replaceEncoding(ast, [booleanToString]);
		case "Unknown":
		case "ObjectKeyword": return replaceEncoding(ast, [unknownToStringTree]);
		case "Enum":
		case "Number":
		case "Literal":
		case "UniqueSymbol":
		case "Symbol":
		case "BigInt": return ast.toCodecStringTree();
		case "Objects":
			validateCanonicalObjectPropertyNames(ast);
			return ast.recur(recur, parameterFromString);
		case "Union": {
			const sortedTypes = toStringTreeReorder(ast.types);
			if (sortedTypes !== ast.types) return new Union$1(sortedTypes, ast.options, ast.annotations, ast.checks, ast.encoding, ast.context, ast.encodingChecks).recur(recur);
			return ast.recur(recur);
		}
		case "Arrays":
		case "Suspend": return ast.recur(recur);
	}
	return ast;
}
const nullToString = /*#__PURE__*/ new Link(/*#__PURE__*/ new Literal$1("null"), /*#__PURE__*/ new Transformation(/*#__PURE__*/ transform$1(() => null), /*#__PURE__*/ transform$1(() => "null")));
const booleanToString = /*#__PURE__*/ new Link(/*#__PURE__*/ new Union$1([/*#__PURE__*/ new Literal$1("true"), /*#__PURE__*/ new Literal$1("false")]), /*#__PURE__*/ new Transformation(/*#__PURE__*/ transform$1((s) => s === "true"), /*#__PURE__*/ String$4()));
const arrayFromSingleTransformation = /*#__PURE__*/ new Transformation(/*#__PURE__*/ transform$1((input) => typeof input === "string" ? [input] : input), /*#__PURE__*/ passthrough$1());
const isCodecArrayFromSingleLink = (link) => link.transformation === arrayFromSingleTransformation;
const toCodecStringTreeAST = /*#__PURE__*/ applyToSelfOrLastLinkEncodingIdempotent((ast) => {
	const out = toCodecStringTreeASTStep(ast, toCodecStringTreeAST, (ast) => {
		throw new globalThis.Error("Missing structural codec for StringTree", { cause: ast });
	});
	if (out !== ast && ast.context !== void 0) return replaceContextLastLink(out, withoutConstructorDefault(ast.context));
	return out;
}, { stopAt: isCodecArrayFromSingleLink });
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Struct.js
/**
* Wraps a plain function as a {@link Lambda} value so it can be used with
* {@link map}, {@link mapPick}, and {@link mapOmit}.
*
* **When to use**
*
* Use to create a typed lambda for struct mapping APIs that need type-level
* input and output tracking.
*
* **Details**
*
* The type parameter `L` encodes both the input and output types at the type
* level, allowing the compiler to track how struct value types change. At
* runtime, the returned value is the same function; `lambda` only adjusts the
* type.
*
* **Example** (Wrapping values in arrays)
*
* ```ts import.meta.vitest
* import { pipe, Struct } from "effect"
*
* interface AsArray extends Struct.Lambda {
*   <A>(self: A): Array<A>
*   readonly "~lambda.out": Array<this["~lambda.in"]>
* }
*
* const asArray = Struct.lambda<AsArray>((a) => [a])
* const result = pipe({ x: 1, y: "hello" }, Struct.map(asArray))
* result // => { x: [1], y: ["hello"] }
* ```
*
* @see {@link Lambda} – the type-level interface
* @see {@link map} – apply a lambda to all struct values
* @stability stable
* @category constructors
* @since 4.0.0
*/
const lambda = (f) => f;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/schemaError.js
const SchemaErrorTypeId = "~effect/Schema/SchemaError";
({ ...BaseProto });
({ ...BaseProto });
({ ...BaseProto });
({ ...BaseProto });
({ ...BaseProto });
({ ...BaseProto });
({ ...BaseProto });
({ ...BaseProto });
/**
* Error thrown or returned when schema decoding or encoding fails.
*
* **Details**
*
* The `issue` field contains a structured {@link SchemaIssue.Issue} tree describing
* every validation failure, including the path to the problematic value and
* the expected type or constraint. The `message` field renders the issue tree
* with the default formatter.
*
* **Gotchas**
*
* Parsing with `reportInput: true` adds an enumerable `input` field to
* value-bearing issues. Built-in messages may include reported input, and
* custom annotations or messages are not sanitized.
*
* **Example** (Inspecting a SchemaError)
*
* ```ts import.meta.vitest
* import { Result, Schema } from "effect"
*
* const result = Schema.decodeUnknownResult(Schema.Number)("not a number")
* const message = Result.isFailure(result) ? result.failure.message : ""
* message // => "Expected number"
* ```
*
* @see {@link isSchemaError} for narrowing unknown values
* @stability stable
* @category errors
* @since 4.0.0
*/
var SchemaError = class extends (/*#__PURE__*/ TaggedError("SchemaError")) {
	[SchemaErrorTypeId] = SchemaErrorTypeId;
	constructor(issue) {
		const stackTraceLimit = getStackTraceLimit();
		setStackTraceLimit(0);
		try {
			super({ issue });
		} finally {
			setStackTraceLimit(stackTraceLimit);
		}
	}
	get message() {
		return defaultFormatter(this.issue);
	}
	toJSON() {
		return {
			_tag: this._tag,
			message: this.message
		};
	}
	[NodeInspectSymbol]() {
		return this.toJSON();
	}
	toString() {
		return `SchemaError(${this.message})`;
	}
};
/**
* Decodes an `unknown` input against a schema, returning an `Option` that is
* `Some` with the decoded value on success or `None` for schema mismatches.
*
* **When to use**
*
* Use when you do not know the input type statically and only need to know
* whether decoding succeeded.
*
* **Details**
*
* Prefer this over {@link decodeUnknownExit} or {@link decodeUnknownEffect}
* when you don't need error details. For input already typed as the schema's
* `Encoded` type use {@link decodeOption}.
* Options may be provided either when creating the decoder or when applying it;
* application options override creation options.
*
* **Gotchas**
*
* Only causes made entirely of schema issues are converted to `None`. Causes
* that contain defects, interruptions, or other non-schema reasons throw
* instead.
*
* @stability stable
* @category decoding
* @since 3.10.0
*/
const decodeUnknownOption = decodeUnknownOption$1;
/**
* Decodes a typed input (the schema's `Encoded` type) against a schema,
* returning an `Option` that is `Some` with the decoded value on success or
* `None` for schema mismatches.
*
* **When to use**
*
* Use when you already have input typed as the schema's `Encoded` type and
* only need to know whether decoding succeeded.
*
* **Details**
*
* For `unknown` input use {@link decodeUnknownOption}.
* Options may be provided either when creating the decoder or when applying it;
* application options override creation options.
*
* **Gotchas**
*
* Only causes made entirely of schema issues are converted to `None`. Causes
* that contain defects, interruptions, or other non-schema reasons throw
* instead.
*
* @stability stable
* @category decoding
* @since 3.10.0
*/
const decodeOption = decodeOption$1;
/**
* Decodes an `unknown` input against a schema, returning a `Result` that
* succeeds with the decoded value or fails with a {@link SchemaError} for schema
* mismatches.
*
* **When to use**
*
* Use when you do not know the input type statically and want schema mismatches
* returned as `Result.fail` with `SchemaError`.
*
* **Details**
*
* For input already typed as the schema's `Encoded` type use
* {@link decodeResult}.
* Options may be provided either when creating the decoder or when applying it;
* application options override creation options.
* Schema mismatches are returned as `Result.fail` with `SchemaError`.
*
* **Gotchas**
*
* Only causes made entirely of schema issues are returned as `Result.fail`.
* Causes that contain defects, interruptions, or other non-schema reasons throw
* instead.
*
* @see {@link SchemaParser.decodeUnknownResult} for the adapter that fails with `SchemaIssue.Issue` directly
*
* @stability stable
* @category decoding
* @since 4.0.0
*/
function decodeUnknownResult(schema, options) {
	const parser = decodeUnknownResult$1(schema, options);
	return (input, options) => {
		return mapError$2(parser(input, options), (issue) => new SchemaError(issue));
	};
}
/**
* Creates a schema from an AST (Abstract Syntax Tree) node.
*
* **Details**
*
* This is the fundamental constructor for all schemas in the Effect Schema
* library. It takes an AST node and wraps it in a fully-typed schema that
* preserves all type information and provides the complete schema API.
*
* The `make` function is used internally to create all primitive schemas like
* `String`, `Number`, `Boolean`, etc., as well as more complex schemas. It's
* the bridge between the untyped AST representation and the strongly-typed
* schema.
*
* @stability stable
* @category constructors
* @since 3.10.0
*/
const make$16 = make$17;
/**
* Marks a struct field as optional, allowing the key to be absent or
* `undefined`.
*
* **Details**
*
* The resulting property may be absent or explicitly set to `undefined`.
* Equivalent to `optionalKey(UndefinedOr(S))`.
*
* Use {@link optionalKey} instead if you want exact optional semantics (absent
* only, not `undefined`).
*
* **Example** (Defining an optional field accepting undefined)
*
* ```ts import.meta.vitest
* import { Schema } from "effect"
*
* const schema = Schema.Struct({
*   name: Schema.String,
*   age: Schema.optional(Schema.Number)
* })
*
* // { readonly name: string; readonly age?: number | undefined }
* type Person = typeof schema.Type
* ```
*
* @stability stable
* @category combinators
* @since 3.10.0
*/
const optional = /*#__PURE__*/ lambda((self) => {
	const schema = UndefinedOr(self);
	return make$16(optional$1(self.ast), { schema });
});
/**
* Creates a schema for a single literal value (string, number, bigint, boolean, or null).
*
* **Example** (Defining a string literal)
*
* ```ts import.meta.vitest
* import { Schema } from "effect"
*
* const schema = Schema.Literal("hello")
* // Type: Schema.Literal<"hello">
* Schema.decodeSync(schema)("hello") // => "hello"
* ```
*
* @see {@link Literals} for a schema that represents a union of literals.
* @see {@link tag} for a schema that represents a literal value that can be
* used as a discriminator field in tagged unions and has a constructor default.
* @stability stable
* @category constructors
* @since 3.10.0
*/
function Literal(literal) {
	const out = make$16(new Literal$1(literal), {
		literal,
		transform(to) {
			return out.pipe(decodeTo(Literal(to), {
				decode: transform$1(() => to),
				encode: transform$1(() => literal)
			}));
		}
	});
	return out;
}
/**
* Schema for the `unknown` type. Accepts any value without validation.
*
* **When to use**
*
* Use as a top schema when you need to accept any input while preserving
* TypeScript's `unknown` safety at use sites.
*
* @see {@link Any} for the `any` variant.
* @stability stable
* @category schemas
* @since 3.10.0
*/
const Unknown = /*#__PURE__*/ make$16(unknown);
/**
* Schema for the `null` literal. Validates that the input is strictly `null`.
*
* @see {@link NullOr} for a union with another schema.
* @stability stable
* @category schemas
* @since 3.10.0
*/
const Null = /*#__PURE__*/ make$16(null_);
/**
* Schema for the `undefined` literal. Validates that the input is strictly `undefined`.
*
* @see {@link UndefinedOr} for a union with another schema.
* @stability stable
* @category schemas
* @since 3.10.0
*/
const Undefined = /*#__PURE__*/ make$16(undefined_);
/**
* Schema for `string` values. Validates that the input is `typeof` `"string"`.
*
* @stability stable
* @category schemas
* @since 4.0.0
*/
const String$2 = /*#__PURE__*/ make$16(string);
/**
* Schema for `number` values, including `NaN`, `Infinity`, and `-Infinity`.
*
* **Details**
*
* Default JSON serializer:
*
* - Finite numbers are serialized as numbers.
* - Non-finite values are serialized as strings (`"NaN"`, `"Infinity"`, `"-Infinity"`).
*
* @see {@link Finite} for a schema that excludes non-finite values.
* @stability stable
* @category schemas
* @since 4.0.0
*/
const Number$1 = /*#__PURE__*/ make$16(number);
/**
* Schema for `boolean` values. Validates that the input is `typeof` `"boolean"`.
*
* **When to use**
*
* Use to validate values that are already JavaScript booleans.
*
* @see {@link BooleanFromBit} for a schema that decodes bit literals `0` or `1` into a boolean
*
* @stability stable
* @category schemas
* @since 4.0.0
*/
const Boolean$1 = /*#__PURE__*/ make$16(boolean);
function makeStruct(ast, fields) {
	return make$16(ast, {
		fields,
		mapFields(f, options) {
			const fields = f(this.fields);
			return makeStruct(struct(fields, options?.unsafePreserveChecks ? this.ast.checks : void 0), fields);
		}
	});
}
/**
* Defines a struct schema from a map of field schemas.
*
* **Details**
*
* Each field value is a schema. Use {@link optionalKey} or {@link optional} to
* mark fields as optional, and {@link mutableKey} to mark them as mutable.
*
* The resulting schema's `Type` is a readonly object type with the fields'
* decoded types. The `Encoded` form mirrors the field schemas' encoded types.
* Declared fields may be inherited and are copied to own properties in the
* output. The `__proto__` field is accepted only when it is an own property.
* Parsing does not guarantee that output keys retain their input order.
*
* **Example** (Defining a basic struct)
*
* ```ts import.meta.vitest
* import { Schema } from "effect"
*
* const Person = Schema.Struct({
*   name: Schema.String,
*   age: Schema.Number,
*   email: Schema.optionalKey(Schema.String)
* })
*
* // { readonly name: string; readonly age: number; readonly email?: string }
* type Person = typeof Person.Type
*
* Schema.decodeUnknownSync(Person)({ name: "Alice", age: 30 }) // => { name: "Alice", age: 30 }
* ```
*
* @stability stable
* @category constructors
* @since 3.10.0
*/
function Struct(fields) {
	return makeStruct(struct(fields, void 0), fields);
}
/**
* Defines a record schema whose dynamic properties are selected by a key schema
* and decoded with a value schema.
*
* **Details**
*
* For dynamic keys, the key schema selects matching own properties and the
* value schema decodes or encodes only those selected properties. Checks on
* string, number, symbol, and template literal key schemas narrow which
* properties are selected.
*
* For transformed key schemas, property selection is based on encoded property
* names before the selected key is decoded.
*
* **Gotchas**
*
* When decoded or encoded key transformations produce the same property key,
* sequential parsing applies selected own properties in selection order, so
* the later selected property overwrites the earlier value. Dynamic key
* selection always examines own properties. Finite literal keys are declared
* fields and may therefore be inherited. Output key order is not guaranteed.
*
* **Example** (Defining a string-keyed record of numbers)
*
* ```ts import.meta.vitest
* import { Schema } from "effect"
*
* const schema = Schema.Record(Schema.String, Schema.Number)
*
* // { readonly [x: string]: number }
* type R = typeof schema.Type
*
* Schema.decodeUnknownSync(schema)({ a: 1, b: 2 }) // => { a: 1, b: 2 }
* ```
*
* @stability stable
* @category constructors
* @since 3.10.0
*/
function Record(key, value) {
	return make$16(record(key.ast, value.ast), {
		key,
		value
	});
}
/**
* @category constructors
* @since 4.0.0
*/
const ArraySchema = /*#__PURE__*/ lambda((schema) => make$16(new Arrays(false, [], [schema.ast]), { value: schema }));
function makeUnion(ast, members) {
	return make$16(ast, {
		members,
		mapMembers(f, options) {
			const members = f(this.members);
			return makeUnion(union(members, this.ast.options, options?.unsafePreserveChecks ? this.ast.checks : void 0), members);
		}
	});
}
/**
* Creates a union schema from an array of member schemas. Members are tested in
* order; the first match is returned.
*
* **Details**
*
* Optionally, specify `mode`:
* - `"anyOf"` (default) — matches if any member matches.
* - `"oneOf"` — matches if exactly one member matches.
*
* **Example** (Defining a string or number union)
*
* ```ts import.meta.vitest
* import { Schema } from "effect"
*
* const schema = Schema.Union([Schema.String, Schema.Number])
*
* Schema.decodeUnknownSync(schema)("hello") // => "hello"
* Schema.decodeUnknownSync(schema)(42) // => 42
* ```
*
* @stability stable
* @category constructors
* @since 3.10.0
*/
function Union(members, options) {
	return makeUnion(union(members, options, void 0), members);
}
/**
* Creates a union schema from an array of literal values.
*
* **Example** (Defining status codes)
*
* ```ts import.meta.vitest
* import { Schema } from "effect"
*
* const schema = Schema.Literals(["active", "inactive", "pending"])
* Schema.decodeSync(schema)("active") // => "active"
* ```
*
* @see {@link Literal} for a schema that represents a single literal.
* @stability stable
* @category constructors
* @since 4.0.0
*/
function Literals(literals) {
	const members = literals.map(Literal);
	return make$16(union(members, void 0, void 0), {
		literals,
		members,
		mapMembers(f) {
			return Union(f(this.members));
		},
		pick(literals) {
			return Literals(literals);
		},
		transform(to) {
			return Union(members.map((member, index) => member.transform(to[index])));
		}
	});
}
/**
* Creates a union schema of `S | null`.
*
* @stability stable
* @category constructors
* @since 3.10.0
*/
const NullOr = /*#__PURE__*/ lambda((self) => Union([self, Null]));
/**
* Creates a union schema of `S | undefined`.
*
* @stability stable
* @category constructors
* @since 3.10.0
*/
const UndefinedOr = /*#__PURE__*/ lambda((self) => Union([self, Undefined]));
function decodeTo(to, transformation) {
	return (from) => {
		return make$16(decodeTo$1(from.ast, to.ast, transformation ? makeTransformation(transformation) : passthrough()), {
			from,
			to
		});
	};
}
/**
* Creates a custom validation filter from a predicate function.
*
* **Details**
*
* The predicate receives the decoded input value, the schema AST, and parse
* options, and returns a `FilterOutput`. Non-success outputs are normalized into
* schema issues. The `annotations` parameter annotates the filter itself; with
* the default formatter, failures use `message` first, `expected` second, and
* `<filter>` when neither is provided.
*
* When `abort` is `true`, parsing stops after this filter fails instead of
* collecting later check failures.
*
* **Example** (Reporting failure at a nested path)
*
* ```ts import.meta.vitest
* import { Result, Schema } from "effect"
*
* const schema = Schema.Struct({ password: Schema.String, confirmPassword: Schema.String }).check(
*   Schema.makeFilter((o) =>
*     o.password === o.confirmPassword
*       ? undefined
*       : { path: ["password"], issue: "password and confirmPassword must match" }
*   )
* )
*
* const result = Schema.decodeUnknownResult(schema)({ password: "123456", confirmPassword: "1234567" })
* if (Result.isFailure(result) && result.failure.issue._tag === "Filter" && result.failure.issue.issue._tag === "Pointer") {
*   result.failure.issue.issue.path // => ["password"]
* }
* ```
*
* **Example** (Reporting multiple failures at once)
*
* ```ts import.meta.vitest
* import { Result, Schema } from "effect"
*
* const schema = Schema.Struct({ a: Schema.Finite, b: Schema.Finite, c: Schema.Finite }).check(
*   Schema.makeFilter((o) => {
*     const issues: Array<Schema.FilterIssue> = []
*     if (o.a > 0) {
*       if (o.b <= 0) issues.push({ path: ["b"], issue: "b must be greater than 0" })
*       if (o.c <= 0) issues.push({ path: ["c"], issue: "c must be greater than 0" })
*     }
*     return issues
*   })
* )
*
* const result = Schema.decodeUnknownResult(schema)({ a: 1, b: 0, c: 0 })
* if (Result.isFailure(result) && result.failure.issue._tag === "Filter" && result.failure.issue.issue._tag === "Composite") {
*   result.failure.issue.issue.issues.map((issue) => issue._tag === "Pointer" ? issue.path : []) // => [["b"], ["c"]]
* }
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const makeFilter = makeFilter$1;
function makeIsMinLength(minLength, minCodePoints, annotations) {
	return makeFilter((input) => input.length >= minLength, {
		expected: `a value with a length of at least ${minLength}`,
		representation: {
			id: "effect/schema/isMinLength",
			payload: { minLength }
		},
		toJsonSchema: ({ type }) => type === "string" ? minLength <= 1 ? { minLength: minCodePoints } : [{ minLength: minCodePoints }, true] : type === "array" ? { minItems: minLength } : type === void 0 ? [{
			minLength: minCodePoints,
			minItems: minLength
		}, true] : [{}, true],
		toCode: () => ({ runtime: `Schema.isMinLength(${minLength})` }),
		[STRUCTURAL_ANNOTATION_KEY]: true,
		arbitraryConstraint: { minLength },
		...annotations
	});
}
/**
* Validates that a value has at least one element. Works with strings and arrays.
* This is equivalent to `isMinLength(1)`.
*
* **Details**
*
* JSON Schema:
*
* This check corresponds to the `minLength: 1` constraint for strings or the
* `minItems: 1` constraint for arrays in JSON Schema.
*
* Arbitrary:
*
* During arbitrary generation, this applies a `minLength: 1`
* constraint to ensure generated strings or arrays are non-empty.
*
* @stability stable
* @category validation
* @since 4.0.0
*/
function isNonEmpty(annotations) {
	return makeIsMinLength(1, 1, annotations);
}
/**
* Schema for non-empty strings. Validates that a string has at least one
* character.
*
* @stability stable
* @category schemas
* @since 3.10.0
*/
const NonEmptyString$1 = /*#__PURE__*/ String$2.check(/*#__PURE__*/ isNonEmpty());
globalThis.RegExp;
globalThis.URL;
const JsonString = /*#__PURE__*/ String$2.annotate({
	expected: "a string that will be decoded as JSON",
	contentMediaType: "application/json"
});
/**
* Returns a schema that decodes a JSON string and then decodes the parsed value
* using the given schema.
*
* **Details**
*
* This is useful when working with JSON-encoded strings where the actual
* structure of the value is known and described by an existing schema.
*
* During decoding, the resulting schema first parses the input string as JSON,
* using `reviver` when provided, and then runs the provided schema on the
* parsed result. During encoding, it first encodes with the provided schema and
* then passes the result to `JSON.stringify` with the optional `replacer` and
* `space`.
*
* **Example** (Formatting encoded JSON)
*
* ```ts import.meta.vitest
* import { Schema } from "effect"
*
* const schema = Schema.Struct({ a: Schema.Number })
* const schemaFromJsonString = Schema.fromJsonString(schema, { space: 2 })
*
* Schema.encodeSync(schemaFromJsonString)({ a: 1 }) // => "{\n  \"a\": 1\n}"
* ```
*
* @stability stable
* @category schemas
* @since 4.0.0
*/
function fromJsonString(schema, options) {
	return JsonString.pipe(decodeTo(schema, fromJsonString$1(options)));
}
globalThis.File;
globalThis.FormData;
globalThis.URLSearchParams;
globalThis.Uint8Array;
/**
* Converts a schema to the StringTree canonical codec, where every leaf value
* becomes a string while preserving the original structure.
*
* **Details**
*
* Derivation does not run transformations. Annotation links may be asynchronous,
* may fail, and may use optional services; the consuming parser chooses the
* execution and failure handling. Links cannot require services not declared by
* the input schema because hooks do not widen the returned service types.
*
* **Gotchas**
*
* Declarations must provide a structural `toCodecStringTree`, `toCodecJson`, or
* `toCodec` encoding. A callback can return `undefined` when the declaration is
* already in canonical StringTree form.
*
* @stability stable
* @category converting
* @since 4.0.0
*/
const toCodecStringTree = toCodecStringTree$1;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Brand.js
/**
* Returns a `Constructor` that **does not apply any runtime checks** and just
* returns the provided value.
*
* **When to use**
*
* Use to create nominal types that allow distinguishing between two values
* of the same type but with different meanings.
*
* @see {@link make} for constructing branded values with validation.
* @see {@link check} for constructing branded values from schema checks.
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
function nominal() {
	return Object.assign((input) => input, {
		option: (input) => some(input),
		result: (input) => succeed$6(input),
		is: (_) => true
	});
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/MutableHashMap.js
const TypeId$16 = "~effect/MutableHashMap";
const MutableHashMapProto = {
	[TypeId$16]: TypeId$16,
	[Symbol.iterator]() {
		return this.backing[Symbol.iterator]();
	},
	toString() {
		return `MutableHashMap(${format$1(Array.from(this))})`;
	},
	toJSON() {
		return {
			_id: "MutableHashMap",
			values: toJson(Array.from(this))
		};
	},
	[NodeInspectSymbol]() {
		return this.toJSON();
	},
	pipe() {
		return pipeArguments(this, arguments);
	}
};
/**
* Creates an empty MutableHashMap.
*
* **When to use**
*
* Use to create a fresh mutable map before adding entries over time.
*
* **Details**
*
* Each call returns a new empty map instance.
*
* **Example** (Creating an empty map)
*
* ```ts import.meta.vitest
* import { MutableHashMap } from "effect"
*
* const map = MutableHashMap.empty<string, number>()
*
* // Add some entries
* MutableHashMap.set(map, "key1", 42)
* MutableHashMap.set(map, "key2", 100)
*
* MutableHashMap.size(map) // => 2
* ```
*
* @see {@link make} for creating a map from explicit entries
* @see {@link fromIterable} for creating a map from an iterable of entries
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const empty$2 = () => {
	const self = Object.create(MutableHashMapProto);
	self.backing = /* @__PURE__ */ new Map();
	self.buckets = /* @__PURE__ */ new Map();
	return self;
};
/**
* Looks up a key in the `MutableHashMap` safely.
*
* **When to use**
*
* Use to safely read a `MutableHashMap` value for a key as an `Option`.
*
* **Details**
*
* Returns `Some(value)` when an equal key is present and `None` when the key is
* absent.
*
* **Example** (Getting a value)
*
* ```ts import.meta.vitest
* import { MutableHashMap, Option } from "effect"
*
* const map = MutableHashMap.make(["key1", 42], ["key2", 100])
*
* MutableHashMap.get(map, "key1") // => Option.some(42)
* MutableHashMap.get(map, "key3") // => Option.none()
*
* // Pipe-able version
* MutableHashMap.get("key1")(map) // => Option.some(42)
* ```
*
* @see {@link has} for checking only whether a key is present
* @see {@link set} for inserting or replacing a value by key
*
* @stability stable
* @category getters
* @since 2.0.0
*/
const get$1 = /*#__PURE__*/ dual(2, (self, key) => {
	if (self.backing.has(key)) return some(self.backing.get(key));
	else if (isSimpleKey(key)) return none();
	const hash$2 = hash(key);
	const bucket = self.buckets.get(hash$2);
	if (bucket === void 0) return none();
	return getFromBucket(self, bucket, key);
});
const isSimpleKey = (u) => typeof u !== "object" && typeof u !== "function";
/**
* Returns an iterable over the values in the `MutableHashMap`.
*
* **When to use**
*
* Use to iterate over the values currently stored in a mutable hash map.
*
* **Example** (Reading values)
*
* ```ts import.meta.vitest
* import { MutableHashMap } from "effect"
*
* const map = MutableHashMap.make(
*   ["apple", 1],
*   ["banana", 2],
*   ["cherry", 3]
* )
*
* const allValues = Array.from(MutableHashMap.values(map)) // => [1, 2, 3]
*
* // Useful for calculations
* allValues.reduce((sum, value) => sum + value, 0) // => 6
*
* // Filter values
* allValues.filter((value) => value > 1) // => [2, 3]
* ```
*
* @see {@link keys} for iterating over stored keys
*
* @stability stable
* @category getters
* @since 3.8.0
*/
const values = (self) => self.backing.values();
const getFromBucket = (self, bucket, key) => {
	for (let i = 0, len = bucket.length; i < len; i++) if (equals$1(key, bucket[i])) {
		const refKey = bucket[i];
		return some(self.backing.get(refKey));
	}
	return none();
};
/**
* Checks whether the MutableHashMap contains the specified key.
*
* **When to use**
*
* Use to test whether a key is present in a `MutableHashMap` without reading
* its value.
*
* **Example** (Checking for a key)
*
* ```ts import.meta.vitest
* import { MutableHashMap } from "effect"
*
* const map = MutableHashMap.make(["key1", 42], ["key2", 100])
*
* MutableHashMap.has(map, "key1") // => true
* MutableHashMap.has(map, "key3") // => false
*
* // Pipe-able version
* MutableHashMap.has("key1")(map) // => true
* ```
*
* @see {@link get} for reading the value as an `Option`
*
* @stability stable
* @category predicates
* @since 2.0.0
*/
const has = /*#__PURE__*/ dual(2, (self, key) => isSome(get$1(self, key)));
/**
* Sets a key-value pair in the MutableHashMap, mutating the map in place.
* If the key already exists, its value is updated.
*
* **When to use**
*
* Use to insert a new `MutableHashMap` entry or replace an existing entry in
* place.
*
* **Example** (Setting key-value pairs)
*
* ```ts import.meta.vitest
* import { MutableHashMap, Option } from "effect"
*
* const map = MutableHashMap.empty<string, number>()
*
* // Add new entries
* MutableHashMap.set(map, "key1", 42)
* MutableHashMap.set(map, "key2", 100)
*
* MutableHashMap.get(map, "key1") // => Option.some(42)
* MutableHashMap.size(map) // => 2
*
* // Update existing entry
* MutableHashMap.set(map, "key1", 999)
* MutableHashMap.get(map, "key1") // => Option.some(999)
*
* // Pipe-able version
* MutableHashMap.set("key3", 300)(map)
* MutableHashMap.size(map) // => 3
* ```
*
* @see {@link modify} for updating an existing value with a function
* @see {@link modifyAt} for setting or removing based on the current optional value
* @see {@link remove} for deleting an entry by key
*
* @stability stable
* @category mutations
* @since 2.0.0
*/
const set$2 = /*#__PURE__*/ dual(3, (self, key, value) => {
	if (self.backing.has(key) || isSimpleKey(key)) {
		self.backing.set(key, value);
		return self;
	}
	const hash$4 = hash(key);
	const bucket = self.buckets.get(hash$4);
	if (bucket === void 0) {
		self.buckets.set(hash$4, [key]);
		self.backing.set(key, value);
		return self;
	}
	let refKey = getRefKey(bucket, key);
	if (refKey === void 0) {
		bucket.push(key);
		refKey = key;
	}
	self.backing.set(refKey, value);
	return self;
});
const getRefKey = (bucket, key) => {
	for (let i = 0, len = bucket.length; i < len; i++) if (equals$1(key, bucket[i])) return bucket[i];
};
/**
* Removes the specified key from the MutableHashMap, mutating the map in place.
* If the key doesn't exist, the map remains unchanged.
*
* **When to use**
*
* Use to delete one key from a mutable hash map in place.
*
* **Example** (Removing a key)
*
* ```ts import.meta.vitest
* import { MutableHashMap } from "effect"
*
* const map = MutableHashMap.make(
*   ["key1", 42],
*   ["key2", 100],
*   ["key3", 200]
* )
*
* MutableHashMap.size(map) // => 3
*
* // Remove existing key
* MutableHashMap.remove(map, "key2")
* MutableHashMap.size(map) // => 2
* MutableHashMap.has(map, "key2") // => false
*
* // Remove non-existent key (no effect)
* MutableHashMap.remove(map, "nonexistent")
* MutableHashMap.size(map) // => 2
*
* // Pipe-able version
* MutableHashMap.remove("key1")(map)
* MutableHashMap.size(map) // => 1
* ```
*
* @see {@link clear} for removing all entries
* @see {@link modifyAt} for conditionally removing based on the current value
*
* @stability stable
* @category mutations
* @since 2.0.0
*/
const remove$2 = /*#__PURE__*/ dual(2, (self, key_) => {
	if (isSimpleKey(key_)) {
		self.backing.delete(key_);
		return self;
	}
	const hash$1 = hash(key_);
	const bucket = self.buckets.get(hash$1);
	if (bucket === void 0) return self;
	for (let i = 0, len = bucket.length; i < len; i++) {
		const bkey = bucket[i];
		if (bkey === key_ || equals$1(key_, bkey)) {
			self.backing.delete(bkey);
			bucket.splice(i, 1);
			break;
		}
	}
	if (bucket.length === 0) self.buckets.delete(hash$1);
	return self;
});
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Fiber.js
const await_ = fiberAwait;
/**
* Interrupts a fiber with a specific fiber ID as the interruptor. This allows
* tracking which fiber initiated the interruption.
*
* **When to use**
*
* Use when runtime diagnostics or tracing should attribute the interruption to
* a specific fiber ID.
*
* **Details**
*
* The returned Effect completes only after the interrupted fiber has completed.
*
* **Gotchas**
*
* The supplied ID affects the recorded interruptor. It does not make
* interruption synchronous or force uninterruptible regions to stop early.
*
* **Example** (Interrupting a fiber as another fiber)
*
* ```ts import.meta.vitest
* import { Effect, Fiber } from "effect"
*
* const program = Effect.gen(function*() {
*   const targetFiber = yield* Effect.forkChild(
*     Effect.delay("5 seconds")(Effect.succeed("task completed"))
*   )
*
*   // Interrupt the fiber, specifying fiber ID 123 as the interruptor
*   yield* Fiber.interruptAs(targetFiber, 123)
* })
*
* await Effect.runPromise(program)
* ```
*
* @see {@link interrupt} for using the current fiber as the interruptor
*
* @stability stable
* @category interruption
* @since 2.0.0
*/
const interruptAs = fiberInterruptAs;
/**
* Interrupts all fibers in the provided iterable, causing them to stop executing
* and clean up any acquired resources.
*
* **When to use**
*
* Use when you need to cancel several forked fibers and wait for their cleanup
* to complete.
*
* **Details**
*
* The current fiber is recorded as the interruptor. The returned Effect
* completes only after all interrupted fibers have completed.
*
* **Gotchas**
*
* Interruption is cooperative for each fiber. The returned Effect can wait for
* uninterruptible work and finalizers in any interrupted fiber.
*
* **Example** (Interrupting multiple fibers)
*
* ```ts import.meta.vitest
* import { Effect, Fiber } from "effect"
*
* const program = Effect.gen(function*() {
*   const fiber1 = yield* Effect.forkChild(Effect.never)
*   const fiber2 = yield* Effect.forkChild(Effect.never)
*   const fiber3 = yield* Effect.forkChild(Effect.never)
*   yield* Fiber.interruptAll([fiber1, fiber2, fiber3])
* })
*
* await Effect.runPromise(program)
* ```
*
* @see {@link interruptAllAs} for specifying the interrupting fiber ID
*
* @stability stable
* @category interruption
* @since 2.0.0
*/
const interruptAll = fiberInterruptAll;
/**
* Interrupts all fibers in the provided iterable using the specified fiber ID as the
* interrupting fiber. This allows you to control which fiber is considered the source
* of the interruption, which can be useful for debugging and tracing.
*
* **When to use**
*
* Use to interrupt several fibers while recording a specific fiber ID as the
* interruptor.
*
* **Details**
*
* The returned Effect completes only after all interrupted fibers have
* completed.
*
* **Gotchas**
*
* The supplied ID affects the recorded interruptor. It does not make
* interruption synchronous or force uninterruptible regions to stop early.
*
* **Example** (Interrupting multiple fibers as another fiber)
*
* ```ts import.meta.vitest
* import { Effect, Fiber } from "effect"
*
* const program = Effect.gen(function*() {
*   // Create a controlling fiber
*   const controllerFiber = yield* Effect.forkChild(Effect.succeed("controller"))
*
*   const worker1 = yield* Effect.forkChild(Effect.never)
*   const worker2 = yield* Effect.forkChild(Effect.never)
*
*   yield* Fiber.interruptAllAs([worker1, worker2], controllerFiber.id)
* })
*
* await Effect.runPromise(program)
* ```
*
* @see {@link interruptAll} for using the current fiber as the interruptor
*
* @stability stable
* @category interruption
* @since 2.0.0
*/
const interruptAllAs = fiberInterruptAllAs;
/**
* Adds a fiber to a `Scope` and returns the same fiber.
*
* **When to use**
*
* Use when a manually managed fiber should be interrupted when a Scope closes.
*
* **Details**
*
* When the scope is closed, the fiber is interrupted. If the scope is already
* closed, the fiber is interrupted immediately.
*
* **Gotchas**
*
* This does not wait for the fiber to complete. It only registers the
* interruption finalizer and returns the same fiber.
*
* @see {@link interrupt} for interrupting and waiting for completion
*
* @stability stable
* @category resource management
* @since 4.0.0
*/
const runIn = fiberRunIn;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Latch.js
/**
* Creates a `Latch` synchronously, outside of `Effect`.
*
* **When to use**
*
* Use when you need to allocate a `Latch` synchronously outside an Effect
* workflow.
*
* **Details**
*
* The latch starts closed by default; pass `true` to create it open.
*
* **Example** (Creating a latch unsafely)
*
* ```ts import.meta.vitest
* import { Effect, Fiber, Latch } from "effect"
*
* const latch = Latch.makeUnsafe(false)
* const waiter = latch.await.pipe(Effect.as("opened"))
*
* const program = Effect.gen(function*() {
*   const fiber = yield* Effect.forkChild(waiter)
*   yield* latch.open
*   return yield* Fiber.join(fiber)
* })
*
* await Effect.runPromise(program) // => "opened"
* ```
*
* @see {@link make} for creating a latch inside Effect code
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const makeUnsafe$4 = makeLatchUnsafe;
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/MutableRef.js
const TypeId$15 = "~effect/MutableRef";
const MutableRefProto = {
	[TypeId$15]: TypeId$15,
	...PipeInspectableProto,
	toJSON() {
		return {
			_id: "MutableRef",
			current: toJson(this.current)
		};
	}
};
/**
* Creates a new MutableRef with the specified initial value.
*
* **When to use**
*
* Use to create a synchronous `MutableRef` initialized with a value.
*
* **Example** (Creating mutable refs)
*
* ```ts import.meta.vitest
* import { MutableRef } from "effect"
*
* // Create a counter reference
* const counter = MutableRef.make(0)
*
* MutableRef.get(counter) // => 0
*
* // Create a configuration reference
* const config = MutableRef.make({ debug: false, timeout: 5000 })
*
* MutableRef.get(config) // => { debug: false, timeout: 5000 }
*
* // Create a string reference
* const status = MutableRef.make("idle")
* MutableRef.set(status, "running")
*
* MutableRef.get(status) // => "running"
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const make$15 = (value) => {
	const ref = Object.create(MutableRefProto);
	ref.current = value;
	return ref;
};
/**
* Sets the MutableRef to a new value and returns the reference.
*
* **When to use**
*
* Use when you need an in-place `MutableRef` replacement that returns the same
* `MutableRef`.
*
* **Example** (Setting values)
*
* ```ts import.meta.vitest
* import { MutableRef } from "effect"
*
* const ref = MutableRef.make("initial")
*
* // Set a new value
* MutableRef.set(ref, "updated")
*
* MutableRef.get(ref) // => "updated"
*
* // Chain set operations (since it returns the ref)
* const result = MutableRef.set(ref, "final")
*
* result === ref // => true
* MutableRef.get(ref) // => "final"
*
* // Set complex objects
* const config = MutableRef.make({ debug: false, verbose: false })
* MutableRef.set(config, { debug: true, verbose: true })
*
* MutableRef.get(config) // => { debug: true, verbose: true }
*
* // Pipe-able version
* const setValue = MutableRef.set("new value")
* setValue(ref)
*
* MutableRef.get(ref) // => "new value"
*
* // Useful for state management
* const state = MutableRef.make<"idle" | "loading" | "success" | "error">("idle")
* MutableRef.set(state, "loading")
* // ... perform async operation
* MutableRef.set(state, "success")
*
* MutableRef.get(state) // => "success"
* ```
*
* @stability stable
* @category mutations
* @since 2.0.0
*/
const set$1 = /*#__PURE__*/ dual(2, (self, value) => {
	self.current = value;
	return self;
});
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/MutableList.js
/**
* Defines the unique symbol used to represent an empty result when taking elements from a MutableList.
* This symbol is returned by `take` when the list is empty, allowing for safe type checking.
*
* **When to use**
*
* Use to detect that `take` returned no element before handling the result as a
* list item.
*
* **Example** (Checking for empty results)
*
* ```ts import.meta.vitest
* import { MutableList } from "effect"
*
* const list = MutableList.make<string>()
*
* MutableList.take(list) === MutableList.Empty // => true
* ```
*
* @stability stable
* @category symbols
* @since 4.0.0
*/
const Empty = /*#__PURE__*/ Symbol.for("effect/MutableList/Empty");
/**
* Creates an empty MutableList.
*
* **Example** (Creating an empty mutable list)
*
* ```ts import.meta.vitest
* import { MutableList } from "effect"
*
* const list = MutableList.make<string>()
*
* list.length // => 0
* MutableList.append(list, "first")
* MutableList.take(list) // => "first"
* list.length // => 0
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const make$14 = () => ({
	head: void 0,
	tail: void 0,
	length: 0
});
const compactHead = (self) => {
	const head = self.head;
	if (head.offset >= 1024 && head === self.tail && head.mutable && (head.array.length - head.offset) * 8 <= head.offset) self.head = self.tail = {
		array: head.array.slice(head.offset),
		mutable: true,
		offset: 0,
		next: void 0
	};
};
const emptyBucket = () => ({
	array: [],
	mutable: true,
	offset: 0,
	next: void 0
});
/**
* Appends an element to the end of the MutableList.
* This operation is optimized for high-frequency usage.
*
* **Example** (Appending elements)
*
* ```ts import.meta.vitest
* import { MutableList } from "effect"
*
* const list = MutableList.make<number>()
* MutableList.append(list, 1)
* MutableList.append(list, 2)
* MutableList.append(list, 3)
*
* MutableList.toArray(list) // => [1, 2, 3]
* list.length // => 3
* ```
*
* @stability stable
* @category mutations
* @since 2.0.0
*/
const append = (self, message) => {
	if (!self.tail) self.head = self.tail = emptyBucket();
	else if (!self.tail.mutable) {
		self.tail.next = emptyBucket();
		self.tail = self.tail.next;
	}
	self.tail.array.push(message);
	self.length++;
};
/**
* Removes all elements from the MutableList, resetting it to an empty state.
* This operation is highly optimized and releases all internal memory.
*
* **Example** (Clearing a mutable list)
*
* ```ts import.meta.vitest
* import { MutableList } from "effect"
*
* const list = MutableList.make<number>()
* MutableList.appendAll(list, [1, 2, 3, 4, 5])
*
* MutableList.clear(list)
*
* MutableList.toArray(list) // => []
* list.length // => 0
* MutableList.take(list) === MutableList.Empty // => true
* ```
*
* @stability stable
* @category mutations
* @since 4.0.0
*/
const clear$2 = (self) => {
	self.head = self.tail = void 0;
	self.length = 0;
};
/**
* Takes up to N elements from the beginning of the MutableList and returns them as an array.
* The taken elements are removed from the list. This operation is optimized for performance
* and includes zero-copy optimizations when possible.
*
* **Details**
*
* Finite fractional values of `n` are rounded down. `NaN` and non-positive
* values leave the list unchanged and return an empty array.
*
* **Example** (Taking batches)
*
* ```ts import.meta.vitest
* import { MutableList } from "effect"
*
* const list = MutableList.make<number>()
* MutableList.appendAll(list, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10])
*
* MutableList.takeN(list, 3) // => [1, 2, 3]
* MutableList.toArray(list) // => [4, 5, 6, 7, 8, 9, 10]
* list.length // => 7
* ```
*
* @stability stable
* @category mutations
* @since 4.0.0
*/
const takeN = (self, n) => {
	n = normalize$1(n);
	if (n <= 0 || !self.head) return [];
	n = Math.min(n, self.length);
	if (n === self.length && self.head?.offset === 0 && !self.head.next) {
		const array = self.head.array;
		clear$2(self);
		return array;
	}
	const array = new Array(n);
	let index = 0;
	let chunk = self.head;
	while (chunk) {
		while (chunk.offset < chunk.array.length) {
			array[index++] = chunk.array[chunk.offset];
			if (chunk.mutable) chunk.array[chunk.offset] = void 0;
			chunk.offset++;
			if (index === n) {
				self.head = chunk.offset === chunk.array.length && chunk.next ? chunk.next : chunk;
				self.length -= n;
				if (self.length === 0) clear$2(self);
				else compactHead(self);
				return array;
			}
		}
		chunk = chunk.next;
	}
	clear$2(self);
	return array;
};
/**
* Takes a single element from the beginning of the MutableList.
* Returns the element if available, or the Empty symbol if the list is empty.
* The taken element is removed from the list.
*
* **Example** (Taking one element)
*
* ```ts import.meta.vitest
* import { MutableList } from "effect"
*
* const list = MutableList.make<string>()
* MutableList.appendAll(list, ["first", "second", "third"])
*
* MutableList.take(list) // => "first"
* MutableList.toArray(list) // => ["second", "third"]
* list.length // => 2
* ```
*
* @stability stable
* @category mutations
* @since 4.0.0
*/
const take$1 = (self) => {
	if (!self.head) return Empty;
	const message = self.head.array[self.head.offset];
	if (self.head.mutable) self.head.array[self.head.offset] = void 0;
	self.head.offset++;
	self.length--;
	if (self.head.offset === self.head.array.length) {
		if (self.head.next) self.head = self.head.next;
		else clear$2(self);
	} else compactHead(self);
	return message;
};
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Queue.js
const TypeId$14 = "~effect/Queue";
const EnqueueTypeId = "~effect/Queue/Enqueue";
const DequeueTypeId = "~effect/Queue/Dequeue";
const variance = {
	_A: identity,
	_E: identity
};
const QueueProto = {
	[TypeId$14]: variance,
	[EnqueueTypeId]: variance,
	[DequeueTypeId]: variance,
	...PipeInspectableProto,
	toJSON() {
		return {
			_id: "effect/Queue",
			state: this.state._tag,
			size: sizeUnsafe(this)
		};
	}
};
/**
* Creates a `Queue` with optional capacity and overflow strategy.
*
* **Details**
*
* By default the queue is unbounded and uses the `"suspend"` strategy. Provide
* `capacity` for a bounded queue and choose `"suspend"`, `"dropping"`, or
* `"sliding"` to control what happens when the queue is full. The returned
* queue can be offered to, taken from, failed, ended, interrupted, or shut down.
*
* **Example** (Creating queues)
*
* ```ts import.meta.vitest
* import { Cause, Effect, Queue } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.make<number, string | Cause.Done>()
*
*   // add messages to the queue
*   yield* Queue.offer(queue, 1)
*   yield* Queue.offer(queue, 2)
*   yield* Queue.offerAll(queue, [3, 4, 5])
*
*   // take messages from the queue
*   const messages = yield* Queue.takeAll(queue)
*
*   // signal that the queue is done
*   yield* Queue.end(queue)
*   const done = yield* Effect.flip(Queue.take(queue))
*
*   // signal that another queue has failed
*   const failedQueue = yield* Queue.make<number, string>()
*   const failed = yield* Queue.fail(failedQueue, "boom")
*   return { messages, done, failed }
* })
*
* await Effect.runPromise(program) // => { messages: [1, 2, 3, 4, 5], done: Cause.Done(), failed: true }
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const make$13 = (options) => withFiber$1((fiber) => {
	const self = Object.create(QueueProto);
	self.dispatcher = fiber.currentDispatcher;
	self.capacity = options?.capacity ?? Number.POSITIVE_INFINITY;
	self.strategy = options?.strategy ?? "suspend";
	self.messages = make$14();
	self.scheduleRunning = false;
	self.state = {
		_tag: "Open",
		takers: /* @__PURE__ */ new Set(),
		offers: /* @__PURE__ */ new Set(),
		awaiters: /* @__PURE__ */ new Set()
	};
	return succeed$5(self);
});
/**
* Creates a bounded queue with the specified capacity that uses backpressure strategy.
*
* **Details**
*
* When the queue reaches capacity, producers will be suspended until space becomes available.
* This ensures all messages are processed but may slow down producers.
*
* **Example** (Creating bounded queues)
*
* ```ts import.meta.vitest
* import { Effect, Queue } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.bounded<string>(5)
*
*   // This will succeed as queue has capacity
*   yield* Queue.offer(queue, "first")
*   yield* Queue.offer(queue, "second")
*
*   const size = yield* Queue.size(queue)
*   return size
* })
*
* await Effect.runPromise(program) // => 2
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const bounded = (capacity) => make$13({ capacity });
/**
* Creates a bounded queue with sliding strategy. When the queue reaches capacity,
* new elements are added and the oldest elements are dropped.
*
* **When to use**
*
* Use when you need producer offers not to block and can accept dropping the
* oldest messages, such as when maintaining a rolling window of recent values.
*
* **Example** (Creating sliding queues)
*
* ```ts import.meta.vitest
* import { Effect, Queue } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.sliding<number>(3)
*
*   // Fill the queue to capacity
*   yield* Queue.offer(queue, 1)
*   yield* Queue.offer(queue, 2)
*   yield* Queue.offer(queue, 3)
*
*   // This will succeed, dropping the oldest element (1)
*   yield* Queue.offer(queue, 4)
*
*   const all = yield* Queue.takeAll(queue)
*   return all
* })
*
* await Effect.runPromise(program) // => [2, 3, 4]
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const sliding = (capacity) => make$13({
	capacity,
	strategy: "sliding"
});
/**
* Creates an unbounded queue that can grow to any size without blocking producers.
*
* **When to use**
*
* Use when you need producers to add messages without backpressure and accept
* unbounded memory growth.
*
* **Example** (Creating unbounded queues)
*
* ```ts import.meta.vitest
* import { Effect, Queue } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.unbounded<string>()
*
*   // Producers can always add messages without blocking
*   yield* Queue.offer(queue, "message1")
*   yield* Queue.offer(queue, "message2")
*   yield* Queue.offerAll(queue, ["message3", "message4", "message5"])
*
*   // Check current size
*   const size = yield* Queue.size(queue)
*
*   // Take all messages
*   const messages = yield* Queue.takeAll(queue)
*   return { size, messages }
* })
*
* await Effect.runPromise(program) // => { size: 5, messages: ["message1", "message2", "message3", "message4", "message5"] }
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const unbounded = () => make$13();
/**
* Adds a message to the queue. Returns `false` if the queue is done.
*
* **Details**
*
* For bounded queues, this operation may suspend if the queue is at capacity,
* depending on the backpressure strategy. For dropping/sliding queues, it may
* return false or succeed immediately by dropping/sliding existing messages.
*
* **Example** (Offering a value)
*
* ```ts import.meta.vitest
* import { Effect, Queue } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.bounded<number>(3)
*
*   // Successfully add messages to queue
*   const success1 = yield* Queue.offer(queue, 1)
*   const success2 = yield* Queue.offer(queue, 2)
*
*   // Queue state
*   const size = yield* Queue.size(queue)
*   return { offered: [success1, success2], size }
* })
*
* await Effect.runPromise(program) // => { offered: [true, true], size: 2 }
* ```
*
* @stability stable
* @category offering
* @since 2.0.0
*/
const offer = /*#__PURE__*/ dual(2, (self, message) => suspend$3(() => offerUnsafe(self, message) ? exitTrue : self.state._tag === "Open" && self.strategy === "suspend" ? offerOrWait(self, message) : exitFalse));
/**
* Adds a message to the queue synchronously. Returns `false` if the queue is done.
*
* **When to use**
*
* Use when you are already in synchronous queue internals or a performance
* boundary where wrapping the mutation in `Effect` is intentionally avoided.
*
* **Gotchas**
*
* This is an unsafe operation that directly modifies the queue without Effect wrapping.
* Use this only when you're certain about the synchronous nature of the operation.
*
* **Example** (Offering a value synchronously)
*
* ```ts import.meta.vitest
* import { Effect, Queue } from "effect"
*
* // Create a queue effect and extract the queue for unsafe operations
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.bounded<number>(3)
*
*   // Add messages synchronously using unsafe API
*   const success1 = Queue.offerUnsafe(queue, 1)
*   const success2 = Queue.offerUnsafe(queue, 2)
*
*   // Check current size
*   const size = Queue.sizeUnsafe(queue)
*   return { offered: [success1, success2], size }
* })
*
* await Effect.runPromise(program) // => { offered: [true, true], size: 2 }
* ```
*
* @stability stable
* @category offering
* @since 4.0.0
*/
const offerUnsafe = (self, message) => {
	if (self.state._tag !== "Open") return false;
	else if (self.messages.length >= self.capacity) {
		if (self.strategy === "sliding") {
			take$1(self.messages);
			append(self.messages, message);
			return true;
		} else if (self.capacity <= 0 && self.state.takers.size > 0) {
			append(self.messages, message);
			releaseTakers(self);
			return true;
		}
		return false;
	}
	append(self.messages, message);
	scheduleReleaseTaker(self);
	return true;
};
/**
* Fails the queue with an error. If the queue is already done, `false` is
* returned.
*
* **Example** (Failing queues with an error)
*
* ```ts import.meta.vitest
* import { Effect, Exit, Queue } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.bounded<number, string>(10)
*
*   // Fail the queue with an error
*   const failed = yield* Queue.fail(queue, "Something went wrong")
*
*   // Taking from the failed queue fails with the error
*   const exit = yield* Effect.exit(Queue.take(queue))
*   return [failed, exit]
* })
*
* await Effect.runPromise(program) // => [true, Exit.fail("Something went wrong")]
* ```
*
* @stability stable
* @category completion
* @since 4.0.0
*/
const fail = /*#__PURE__*/ dual(2, (self, error) => failCause(self, causeFail(error)));
/**
* Fails the queue with a cause. If the queue is already done, `false` is
* returned.
*
* **Example** (Failing queues with a cause)
*
* ```ts import.meta.vitest
* import { Cause, Effect, Exit, Queue } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.bounded<number, string>(10)
*
*   // Create a cause and fail the queue
*   const cause = Cause.fail("Queue processing failed")
*   const failed = yield* Queue.failCause(queue, cause)
*
*   // The queue is now done with the specified failure cause
*   const exit = yield* Effect.exit(Queue.take(queue))
*   return [failed, exit]
* })
*
* await Effect.runPromise(program) // => [true, Exit.failCause(Cause.fail("Queue processing failed"))]
* ```
*
* @stability stable
* @category completion
* @since 4.0.0
*/
const failCause = /*#__PURE__*/ dual(2, (self, cause) => sync$1(() => failCauseUnsafe(self, cause)));
/**
* Fails the queue with a cause synchronously. If the queue is already done, `false` is
* returned.
*
* **When to use**
*
* Use when queue completion must be driven from synchronous internals while
* preserving the full failure `Cause`.
*
* **Gotchas**
*
* This is an unsafe operation that directly modifies the queue without Effect wrapping.
*
* **Example** (Failing queues with a cause synchronously)
*
* ```ts import.meta.vitest
* import { Cause, Effect, Exit, Queue } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.bounded<number, string>(10)
*
*   // Create a cause and fail the queue synchronously
*   const cause = Cause.fail("Processing error")
*   const failed = Queue.failCauseUnsafe(queue, cause)
*
*   // The queue is now done with the specified failure cause
*   const exit = Queue.takeUnsafe(queue)
*   return [failed, exit]
* })
*
* await Effect.runPromise(program) // => [true, Exit.failCause(Cause.fail("Processing error"))]
* ```
*
* @stability stable
* @category completion
* @since 4.0.0
*/
const failCauseUnsafe = (self, cause) => {
	if (self.state._tag !== "Open") return false;
	const exit = exitFailCause(cause);
	const fail = exitZipRight(exit, exitFailDone);
	if (self.state.offers.size === 0 && self.messages.length === 0) {
		finalize(self, fail);
		return true;
	}
	self.state = {
		...self.state,
		_tag: "Closing",
		exit: fail
	};
	scheduleReleaseTaker(self);
	return true;
};
/**
* Signals queue completion.
*
* **When to use**
*
* Use to stop accepting new offers while allowing already queued messages to be
* consumed.
*
* **Details**
*
* Returns `false` if the queue is already done.
*
* **Example** (Ending queues)
*
* ```ts import.meta.vitest
* import { Cause, Effect, Queue } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.bounded<number, Cause.Done>(10)
*
*   // Add some messages
*   yield* Queue.offer(queue, 1)
*   yield* Queue.offer(queue, 2)
*
*   // Signal completion - no more messages will be accepted
*   const ended = yield* Queue.end(queue)
*
*   // Trying to offer more messages will return false
*   const offerResult = yield* Queue.offer(queue, 3)
*
*   // But we can still take existing messages
*   const message = yield* Queue.take(queue)
*   return [ended, offerResult, message]
* })
*
* await Effect.runPromise(program) // => [true, false, 1]
* ```
*
* @stability stable
* @category completion
* @since 4.0.0
*/
const end = (self) => failCause(self, causeFail(Done$1()));
/**
* Signals queue completion synchronously.
*
* **When to use**
*
* Use when implementing low-level queue integrations that must complete a queue
* without wrapping the operation in `Effect`.
*
* **Details**
*
* Returns `false` if the queue is already done.
*
* **Gotchas**
*
* This is an unsafe operation that directly modifies the queue without Effect wrapping.
*
* **Example** (Ending queues synchronously)
*
* ```ts import.meta.vitest
* import { Cause, Effect, Queue } from "effect"
*
* // Create a queue and use unsafe operations
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.bounded<number, Cause.Done>(10)
*
*   // Add some messages
*   Queue.offerUnsafe(queue, 1)
*   Queue.offerUnsafe(queue, 2)
*
*   // End the queue synchronously
*   const ended = Queue.endUnsafe(queue)
*
*   // Existing messages can still be consumed while the queue is closing
*   const states = [queue.state._tag]
*
*   Queue.takeUnsafe(queue)
*   Queue.takeUnsafe(queue)
*
*   // After buffered messages are consumed, the queue is done
*   states.push(queue.state._tag)
*   return { ended, states }
* })
*
* await Effect.runPromise(program) // => { ended: true, states: ["Closing", "Done"] }
* ```
*
* @stability stable
* @category completion
* @since 4.0.0
*/
const endUnsafe = (self) => failCauseUnsafe(self, causeFail(Done$1()));
/**
* Shuts down the queue immediately, discarding buffered messages and resuming
* pending operations.
*
* **Details**
*
* Returns `true` when the queue is shut down by this call, or `false` when it
* has already been shut down or completed.
*
* **Example** (Shutting down queues)
*
* ```ts import.meta.vitest
* import { Effect, Queue } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.bounded<number>(2)
*
*   // Add messages
*   yield* Queue.offer(queue, 1)
*   yield* Queue.offer(queue, 2)
*
*   // Shutdown clears buffered messages and prevents further offers
*   const wasShutdown = yield* Queue.shutdown(queue)
*
*   // Queue is now done and cleared
*   const size = yield* Queue.size(queue)
*   return { wasShutdown, size }
* })
*
* await Effect.runPromise(program) // => { wasShutdown: true, size: 0 }
* ```
*
* @see {@link shutdownUnsafe} for synchronous shutdown
* @stability stable
* @category completion
* @since 2.0.0
*/
const shutdown = (self) => sync$1(() => shutdownUnsafe(self));
/**
* Shuts down the queue synchronously, discarding buffered messages and resuming
* pending operations.
*
* **When to use**
*
* Use when a synchronous callback must discard buffered messages and settle
* pending queue operations before returning.
*
* **Details**
*
* An open queue completes with an interruption. A queue already closing retains
* its completion cause. Call `failCauseUnsafe` first to shut down with a specific
* failure. Returns `true` when the queue is shut down by this call, or `false`
* when it has already been shut down or completed.
*
* @see {@link shutdown} for the effectful variant
* @see {@link failCauseUnsafe} to set a failure before discarding buffered messages
* @stability stable
* @category completion
* @since 4.0.0
*/
const shutdownUnsafe = (self) => {
	if (self.state._tag === "Done") return false;
	clear$2(self.messages);
	const offers = self.state.offers;
	finalize(self, self.state._tag === "Open" ? exitInterrupt : self.state.exit);
	for (const entry of offers) resumeUnoffered(entry);
	return true;
};
/**
* Takes all currently available messages, waiting until at least one message
* is available when the queue is empty.
*
* **When to use**
*
* Use when consumers should process the next non-empty batch of buffered
* messages instead of repeatedly taking one message at a time.
*
* **Details**
*
* Returns a non-empty array. If the queue completes or fails before a message
* can be taken, the effect fails with the queue's terminal error.
*
* **Example** (Taking all available values)
*
* ```ts import.meta.vitest
* import { Cause, Effect, Queue } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.bounded<number, Cause.Done>(5)
*
*   // Add several messages
*   yield* Queue.offerAll(queue, [1, 2, 3, 4, 5])
*
*   // Take all available messages
*   const messages1 = yield* Queue.takeAll(queue)
*   return messages1
* })
*
* await Effect.runPromise(program) // => [1, 2, 3, 4, 5]
* ```
*
* @stability stable
* @category taking
* @since 2.0.0
*/
const takeAll = (self) => takeBetween(self, 1, Number.POSITIVE_INFINITY);
/**
* Takes between `min` and `max` messages from the queue.
*
* **Details**
*
* The operation waits when fewer than the required minimum messages are
* available. It returns at most `max` messages. Finite fractional bounds are
* rounded down, while `NaN` and non-positive bounds are treated as `0`. If the
* queue is closing, drains the currently available messages even when fewer
* than `min` are available. Once the queue is done, the effect fails with the
* queue's terminal error.
*
* **Example** (Taking a bounded batch of values)
*
* ```ts import.meta.vitest
* import { Cause, Effect, Queue } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.bounded<number>(10)
*
*   // Add several messages
*   yield* Queue.offerAll(queue, [1, 2, 3, 4, 5, 6, 7, 8])
*
*   // Take between 2 and 5 messages
*   const batch1 = yield* Queue.takeBetween(queue, 2, 5)
*
*   // Take between 1 and 10 messages (but only 3 remain)
*   const batch2 = yield* Queue.takeBetween(queue, 1, 10)
*
*   // No more messages available, will wait or return done
*   // const batch3 = yield* Queue.takeBetween(queue, 1, 3)
*   return [batch1, batch2]
* })
*
* await Effect.runPromise(program) // => [[1, 2, 3, 4, 5], [6, 7, 8]]
* ```
*
* @stability stable
* @category taking
* @since 2.0.0
*/
const takeBetween = /*#__PURE__*/ dual(3, (self, min, max) => {
	min = normalize$1(min);
	max = normalize$1(max);
	return suspendTake(() => takeBetweenUnsafe(self, min, max) ?? andThen$1(awaitTake(self, () => canTake(self, min)), takeBetween(self, min, max)));
});
/**
* Takes a single message from the queue, or wait for a message to be
* available.
*
* **Details**
*
* If the queue is done, it will fail with `Done`. If the
* queue fails, the Effect will fail with the error.
*
* **Example** (Taking one value)
*
* ```ts import.meta.vitest
* import { Cause, Effect, Exit, Queue } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.bounded<string, Cause.Done>(3)
*
*   // Add some messages
*   yield* Queue.offer(queue, "first")
*   yield* Queue.offer(queue, "second")
*
*   // Take messages one by one
*   const msg1 = yield* Queue.take(queue)
*   const msg2 = yield* Queue.take(queue)
*
*   // End the queue
*   yield* Queue.end(queue)
*
*   // Taking from an ended queue fails with Done
*   const result = yield* Effect.exit(Queue.take(queue))
*   return [[msg1, msg2], result]
* })
*
* await Effect.runPromise(program) // => [["first", "second"], Exit.fail(Cause.Done())]
* ```
*
* @stability stable
* @category taking
* @since 2.0.0
*/
const take = (self) => suspendTake(() => takeUnsafe(self) ?? andThen$1(awaitTake(self, () => canTake(self, 1)), take(self)));
/**
* Attempts to take one message from the queue synchronously.
*
* **When to use**
*
* Use when polling queue internals must not suspend or register a waiting taker,
* and `undefined` is an acceptable result for an empty queue.
*
* **Details**
*
* Returns an `Exit` for an immediately available message or for the queue's
* terminal state. Returns `undefined` when no message is immediately available.
* This operation does not wait or register a taker.
*
* **Example** (Taking one value synchronously)
*
* ```ts import.meta.vitest
* import { Effect, Exit, Queue } from "effect"
*
* // Create a queue and use unsafe operations
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.bounded<number>(10)
*
*   // Add some messages
*   Queue.offerUnsafe(queue, 1)
*   Queue.offerUnsafe(queue, 2)
*
*   // Take a message synchronously
*   const result1 = Queue.takeUnsafe(queue)
*
*   const result2 = Queue.takeUnsafe(queue)
*
*   // No more messages - returns undefined
*   const result3 = Queue.takeUnsafe(queue)
*   return [result1, result2, result3]
* })
*
* await Effect.runPromise(program) // => [Exit.succeed(1), Exit.succeed(2), undefined]
* ```
*
* @stability stable
* @category taking
* @since 4.0.0
*/
const takeUnsafe = (self) => {
	if (self.state._tag === "Done") return self.state.exit;
	if (self.messages.length > 0) {
		const message = take$1(self.messages);
		releaseCapacity(self);
		return exitSucceed(message);
	} else if (self.capacity <= 0 && self.state.offers.size > 0) {
		const message = takeOfferUnsafe(self.state.offers);
		releaseCapacity(self);
		return exitSucceed(message);
	}
};
/**
* Returns the current number of buffered messages in the queue synchronously.
*
* **When to use**
*
* Use when you need an immediate `Queue` size snapshot for diagnostics or
* internals and do not need the read wrapped in `Effect`.
*
* **Details**
*
* After `endUnsafe`, a queue remains `Closing` while buffered messages are
* drained, and its size continues to include those messages. A `Done` queue
* reports a size of `0`. This unsafe operation reads the queue state directly
* without Effect wrapping.
*
* **Example** (Checking queue size synchronously)
*
* ```ts import.meta.vitest
* import { Cause, Effect, Queue } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.bounded<number, Cause.Done>(10)
*
*   // Check size of empty queue
*   const size1 = Queue.sizeUnsafe(queue)
*
*   // Add some messages
*   Queue.offerUnsafe(queue, 1)
*   Queue.offerUnsafe(queue, 2)
*   Queue.offerUnsafe(queue, 3)
*
*   // Check size after adding messages
*   const size2 = Queue.sizeUnsafe(queue)
*
*   // End the queue
*   Queue.endUnsafe(queue)
*
*   // Ending retains the buffered size while the queue is Closing
*   const size3 = Queue.sizeUnsafe(queue)
*   return [size1, size2, size3]
* })
*
* await Effect.runPromise(program) // => [0, 3, 3]
* ```
*
* @stability stable
* @category sizes
* @since 4.0.0
*/
const sizeUnsafe = (self) => self.state._tag === "Done" ? 0 : self.messages.length;
const exitFalse = /*#__PURE__*/ exitSucceed(false);
const exitTrue = /*#__PURE__*/ exitSucceed(true);
const exitFailDone = /*#__PURE__*/ exitFail(/*#__PURE__*/ Done$1());
const exitInterrupt = /*#__PURE__*/ exitInterrupt$1();
const releaseTakers = (self) => {
	if (self.state._tag === "Done" || self.state.takers.size === 0) return;
	for (const taker of self.state.takers) {
		if (!taker.ready()) continue;
		self.state.takers.delete(taker);
		taker.resume(exitVoid);
		if (self.messages.length === 0) break;
	}
};
const scheduleReleaseTaker = (self) => {
	if (self.scheduleRunning || self.state._tag === "Done" || self.state.takers.size === 0) return;
	self.scheduleRunning = true;
	self.dispatcher.scheduleTask(() => {
		self.scheduleRunning = false;
		releaseTakers(self);
	}, 0);
};
const takeBetweenUnsafe = (self, min, max) => {
	if (self.state._tag === "Done") return self.state.exit;
	else if (max <= 0 || min <= 0) return exitSucceed([]);
	else if (!canTake(self, min)) return;
	const messages = self.messages.length > 0 ? takeN(self.messages, max) : [takeOfferUnsafe(self.state.offers)];
	releaseCapacity(self);
	return exitSucceed(messages);
};
const suspendTake = /*#__PURE__*/ makePrimitive({
	op: "QueueTake",
	[evaluate](fiber) {
		const effect = this[args]();
		return isExit(effect) ? effect[evaluate](fiber) : effect;
	}
});
const canTake = (self, min) => self.messages.length >= (self.state._tag === "Closing" ? 1 : Math.min(min, self.capacity || 1)) || self.capacity <= 0 && self.state._tag !== "Done" && self.state.offers.size > 0;
const awaitTake = (self, ready) => callback$2((resume) => {
	if (self.state._tag === "Done") return resume(self.state.exit);
	if (ready()) return resume(exitVoid);
	const taker = {
		ready,
		resume
	};
	self.state.takers.add(taker);
	return sync$1(() => {
		if (self.state._tag !== "Done") self.state.takers.delete(taker);
	});
});
const offerOrWait = (self, message) => callback$2((resume) => offerUnsafe(self, message) ? resume(exitTrue) : waitToOffer(self, {
	_tag: "Single",
	message,
	resume
}));
const waitToOffer = (self, entry) => {
	if (self.state._tag !== "Open") return resumeUnoffered(entry);
	const offers = self.state.offers;
	offers.add(entry);
	return sync$1(() => {
		if (self.state._tag === "Done") return;
		offers.delete(entry);
		if (self.state._tag === "Closing" && offers.size === 0 && self.messages.length === 0) finalize(self, self.state.exit);
	});
};
const resumeUnoffered = (entry) => entry._tag === "Single" ? entry.resume(exitFalse) : entry.resume(exitSucceed(entry.remaining.slice(entry.offset)));
const takeOfferUnsafe = (offers) => {
	const entry = offers.values().next().value;
	if (entry._tag === "Single") {
		offers.delete(entry);
		entry.resume(exitTrue);
		return entry.message;
	}
	const message = entry.remaining[entry.offset++];
	if (entry.offset === entry.remaining.length) {
		offers.delete(entry);
		entry.resume(exitSucceed([]));
	}
	return message;
};
const releaseCapacity = (self) => {
	if (self.state._tag === "Done") return isDoneCause(self.state.exit.cause);
	else if (self.state.offers.size === 0) {
		if (self.state._tag === "Closing" && self.messages.length === 0) {
			finalize(self, self.state.exit);
			return isDoneCause(self.state.exit.cause);
		}
		return false;
	}
	for (const entry of self.state.offers) {
		let n = self.capacity - self.messages.length;
		if (n <= 0) break;
		else if (entry._tag === "Single") {
			append(self.messages, entry.message);
			self.state.offers.delete(entry);
			entry.resume(exitTrue);
		} else {
			for (; entry.offset < entry.remaining.length; entry.offset++) {
				if (n === 0) return false;
				append(self.messages, entry.remaining[entry.offset]);
				n--;
			}
			self.state.offers.delete(entry);
			entry.resume(exitSucceed([]));
		}
		const state = self.state;
		if (state._tag === "Done") return isDoneCause(state.exit.cause);
	}
	return false;
};
const finalize = (self, exit) => {
	if (self.state._tag === "Done") return;
	const openState = self.state;
	self.state = {
		_tag: "Done",
		exit
	};
	for (const taker of openState.takers) taker.resume(exit);
	openState.takers.clear();
	for (const awaiter of openState.awaiters) awaiter(exit);
	openState.awaiters.clear();
};
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Channel.js
/**
* Provides low-level building blocks for streaming data through Effect.
*
* A `Channel` can read input elements, write output elements, fail with a typed
* error, and finish with a typed result while managing resources safely.
* Streams and sinks are built on channels, so most application code uses those
* higher-level modules instead. This module is useful when implementing stream
* operators or specialized streaming workflows.
*
* @stability stable
* @since 2.0.0
*/
/**
* Runtime identifier stored on `Channel` values and used by `isChannel` to
* recognize them.
*
* @stability stable
* @category type IDs
* @since 4.0.0
*/
const TypeId$13 = "~effect/Channel";
/**
* Checks whether a value is a `Channel`.
*
* **Example** (Checking for channels)
*
* ```ts import.meta.vitest
* import { Channel } from "effect"
*
* const channel = Channel.succeed(42)
* Channel.isChannel(channel) // => true
* Channel.isChannel("not a channel") // => false
* ```
*
* @stability stable
* @category guards
* @since 3.5.4
*/
const isChannel = (u) => hasProperty(u, TypeId$13);
const ChannelProto = {
	[TypeId$13]: {
		_Env: identity,
		_InErr: identity,
		_InElem: identity,
		_OutErr: identity,
		_OutElem: identity
	},
	pipe() {
		return pipeArguments(this, arguments);
	}
};
/**
* Creates a `Channel` from a transformation function that operates on upstream pulls.
*
* **Example** (Creating channels from transforms)
*
* ```ts import.meta.vitest
* import { Channel, Effect } from "effect"
*
* const channel = Channel.fromTransform((upstream, scope) =>
*   Effect.succeed(upstream)
* )
* await Effect.runPromise(Channel.runCollect(channel)) // => []
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const fromTransform$1 = (transform) => {
	const self = Object.create(ChannelProto);
	self.transform = (upstream, scope) => catchCause(transform(upstream, scope), (cause) => succeed$1(failCause$1(cause)));
	return self;
};
/**
* Transforms a Channel by applying a function to its Pull implementation.
*
* **Example** (Transforming pull behavior)
*
* ```ts import.meta.vitest
* import { Channel, Effect } from "effect"
*
* // Transform a channel by modifying its pull behavior
* const originalChannel = Channel.fromIterable([1, 2, 3])
*
* const transformedChannel = Channel.transformPull(
*   originalChannel,
*   (pull, scope) =>
*     Effect.succeed(
*       Effect.map(pull, (value) => value * 2)
*     )
* )
* await Effect.runPromise(Channel.runCollect(transformedChannel)) // => [2, 4, 6]
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const transformPull$1 = (self, f) => fromTransform$1((upstream, scope) => flatMap(toTransform(self)(upstream, scope), (pull) => f(pull, scope)));
/**
* Creates a `Channel` from an `Effect` that produces a `Pull`.
*
* **Example** (Creating channels from pulls)
*
* ```ts import.meta.vitest
* import { Cause, Channel, Effect } from "effect"
*
* const channel = Channel.fromPull(Effect.sync(() => {
*   let emitted = false
*   return Effect.suspend(() => {
*     if (emitted) return Cause.done()
*     emitted = true
*     return Effect.succeed(42)
*   })
* }))
* await Effect.runPromise(Channel.runCollect(channel)) // => [42]
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const fromPull$1 = (effect) => fromTransform$1((_, __) => effect);
/**
* Creates a `Channel` from a transformation function that operates on upstream
* pulls, but also provides a forked scope that closes when the resulting
* Channel completes.
*
* **When to use**
*
* Use when building channels that require scoped resource lifecycle management,
* providing both the channel scope and a forked scope that automatically closes
* when the channel completes.
*
* @see {@link fromTransform} for a simpler transformation without a forked scope
* @stability stable
* @category constructors
* @since 4.0.0
*/
const fromTransformBracket = (f) => fromTransform$1(fnUntraced(function* (upstream, scope) {
	const closableScope = forkUnsafe(scope);
	const onCause = (cause) => close(closableScope, doneExitFromCause(cause));
	const pull = yield* onError(f(upstream, scope, closableScope), onCause);
	return onError(pull, onCause);
}));
/**
* Converts a `Channel` back to its underlying transformation function.
*
* **Example** (Extracting channel transforms)
*
* ```ts import.meta.vitest
* import { Channel, Effect } from "effect"
*
* const channel = Channel.succeed(42)
* const transform = Channel.toTransform(channel)
* typeof transform // => "function"
* Effect.runSync(Channel.runCollect(channel)) // => [42]
* ```
*
* @stability stable
* @category destructors
* @since 4.0.0
*/
const toTransform = (channel) => channel.transform;
const asyncQueue = (scope, f, options) => make$13({
	capacity: options?.bufferSize,
	strategy: options?.strategy
}).pipe(tap((queue) => addFinalizer$1(scope, shutdown(queue))), tap((queue) => provide$4(f(queue), scope).pipe(catchCause((cause) => failCause(queue, cause)), forkIn(scope))));
/**
* Creates a `Channel` that interacts with a callback function using a queue, emitting arrays.
*
* **Example** (Creating array channels from callbacks)
*
* ```ts import.meta.vitest
* import { Channel, Effect, Queue } from "effect"
*
* const channel = Channel.callbackArray<number>(Effect.fn(function*(queue) {
*   yield* Queue.offer(queue, 1)
*   yield* Queue.offer(queue, 2)
*   yield* Queue.end(queue)
* }))
* await Effect.runPromise(Channel.runCollect(channel)) // => [[1, 2]]
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const callbackArray = (f, options) => fromTransform$1((_, scope) => map$3(asyncQueue(scope, f, options), takeAll));
/**
* Creates a `Channel` that lazily evaluates to another channel.
*
* **Example** (Suspending channel creation)
*
* ```ts import.meta.vitest
* import { Channel, Effect } from "effect"
*
* const channel = Channel.suspend(() => Channel.succeed(42))
* Effect.runSync(Channel.runCollect(channel)) // => [42]
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const suspend$1 = (evaluate) => fromTransform$1((upstream, scope) => suspend$2(() => toTransform(evaluate())(upstream, scope)));
/**
* Represents a `Channel` that emits no elements.
*
* **Example** (Creating empty channels)
*
* ```ts import.meta.vitest
* import { Channel, Effect } from "effect"
*
* // Create an empty channel
* const emptyChannel = Channel.empty
*
* // Use empty channel in composition
* const combined = Channel.concatWith(emptyChannel, () => Channel.succeed(42))
* // Will immediately provide the second channel's output
*
* // Empty channel can be used as a no-op in conditional logic
* const conditionalChannel = (shouldEmit: boolean) =>
*   shouldEmit ? Channel.succeed("data") : Channel.empty
*
* Effect.runSync(Channel.runCollect(conditionalChannel(true))) // => ["data"]
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const empty$1 = /*#__PURE__*/ fromPull$1(/*#__PURE__*/ succeed$1(/*#__PURE__*/ done$1()));
/**
* Creates a channel from a queue that emits arrays of elements.
*
* **Example** (Creating batched channels from queues)
*
* ```ts import.meta.vitest
* import { Cause, Channel, Effect, Queue } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.bounded<number, Cause.Done>(4)
*   yield* Queue.offerAll(queue, [1, 2, 3, 4])
*   yield* Queue.end(queue)
*   const arrayChannel = Channel.fromQueueArray(queue)
*   return yield* Channel.runCollect(arrayChannel)
* })
* await Effect.runPromise(program) // => [[1, 2, 3, 4]]
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const fromQueueArray = (queue) => fromPull$1(succeed$1(takeAll(queue)));
/**
* Maps the output of this channel using the specified function.
*
* **Example** (Mapping channel output)
*
* ```ts import.meta.vitest
* import { Channel, Data, Effect } from "effect"
*
* class TransformError extends Data.TaggedError("TransformError")<{
*   readonly reason: string
* }> {}
*
* // Basic mapping of channel values
* const numbersChannel = Channel.fromIterable([1, 2, 3, 4, 5])
* const doubledChannel = Channel.map(numbersChannel, (n) => n * 2)
* Effect.runSync(Channel.runCollect(doubledChannel)) // => [2, 4, 6, 8, 10]
*
* // Transform string data
* const wordsChannel = Channel.fromIterable(["hello", "world", "effect"])
* const upperCaseChannel = Channel.map(wordsChannel, (word) => word.toUpperCase())
* Effect.runSync(Channel.runCollect(upperCaseChannel)) // => ["HELLO", "WORLD", "EFFECT"]
*
* // Complex object transformation
* type User = { id: number; name: string }
* type UserDisplay = { displayName: string; isActive: boolean }
*
* const usersChannel = Channel.fromIterable([
*   { id: 1, name: "Alice" },
*   { id: 2, name: "Bob" }
* ])
* const displayChannel = Channel.map(usersChannel, (user): UserDisplay => ({
*   displayName: `User: ${user.name}`,
*   isActive: true
* }))
* Effect.runSync(Channel.runCollect(displayChannel)) // => [{ displayName: "User: Alice", isActive: true }, { displayName: "User: Bob", isActive: true }]
* ```
*
* @stability stable
* @category sequencing
* @since 2.0.0
*/
const map$2 = /*#__PURE__*/ dual(2, (self, f) => transformPull$1(self, (pull) => sync(() => {
	let i = 0;
	return map$3(pull, (o) => f(o, i++));
})));
/**
* Maps the done value of this channel using the specified function.
*
* @stability stable
* @category sequencing
* @since 4.0.0
*/
const mapDone = /*#__PURE__*/ dual(2, (self, f) => mapDoneEffect(self, (o) => succeed$1(f(o))));
/**
* Maps the done value of this channel using the specified effectful function.
*
* **When to use**
*
* Use when the terminal done value transformation needs services or can fail,
* while emitted elements should pass through unchanged.
*
* @stability stable
* @category sequencing
* @since 4.0.0
*/
const mapDoneEffect = /*#__PURE__*/ dual(2, (self, f) => transformPull$1(self, (pull) => succeed$1(catchDone(pull, (done) => flatMap(f(done), done$1)))));
/**
* Filters arrays of elements emitted by a channel, applying the filter
* to each element within the arrays and only emitting non-empty filtered arrays.
*
* **Example** (Filtering array output)
*
* ```ts import.meta.vitest
* import { Array, Channel, Effect } from "effect"
*
* const nonEmptyArrayPredicate = Array.isReadonlyArrayNonEmpty
*
* // Create a channel that outputs arrays of mixed data
* const arrayChannel = Channel.fromIterable([
*   Array.make(1, 2, 3, 4, 5),
*   Array.make(6, 7, 8, 9, 10),
*   Array.make(11, 12, 13, 14, 15)
* ]).pipe(Channel.filter(nonEmptyArrayPredicate))
*
* // Filter arrays to keep only even numbers
* const evenArraysChannel = Channel.filterArray(arrayChannel, (n) => n % 2 === 0)
* Effect.runSync(Channel.runCollect(evenArraysChannel)) // => [[2, 4], [6, 8, 10], [12, 14]]
* // Note: Only non-empty filtered arrays are emitted
*
* // Arrays that would become empty after filtering are discarded entirely
* const oddChannel = Channel.fromIterable([
*   Array.make(1, 3, 5),
*   Array.make(2, 4),
*   Array.make(7, 9)
* ]).pipe(Channel.filter(nonEmptyArrayPredicate))
* const filteredOddChannel = Channel.filterArray(oddChannel, (n) => n % 2 === 0)
* Effect.runSync(Channel.runCollect(filteredOddChannel)) // => [[2, 4]]
* ```
*
* @stability stable
* @category filtering
* @since 4.0.0
*/
const filterArray = /*#__PURE__*/ dual(2, (self, predicate) => transformPull$1(self, (pull) => succeed$1(flatMap(pull, function loop(arr) {
	const passes = [];
	for (let i = 0; i < arr.length; i++) if (predicate(arr[i])) passes.push(arr[i]);
	return isReadonlyArrayNonEmpty(passes) ? succeed$1(passes) : flatMap(pull, loop);
}))));
/**
* Returns a new channel, which is the merge of this channel and the specified
* channel.
*
* **Example** (Merging channels)
*
* ```ts import.meta.vitest
* import { Channel, Effect } from "effect"
*
* // Create two channels
* const leftChannel = Channel.fromIterable([1, 2, 3])
* const rightChannel = Channel.fromIterable(["a", "b", "c"])
*
* // The default "both" strategy waits for both channels to complete
* const mergedChannel = Channel.merge(leftChannel, rightChannel)
*
* const values = await Effect.runPromise(Channel.runCollect(mergedChannel))
* values.map(String).sort() // => ["1", "2", "3", "a", "b", "c"]
* ```
*
* @stability stable
* @category combining
* @since 4.0.0
*/
const merge$1 = /*#__PURE__*/ dual((args) => isChannel(args[0]) && isChannel(args[1]), (left, right, options) => fromTransformBracket(fnUntraced(function* (upstream, _scope, forkedScope) {
	const strategy = options?.haltStrategy ?? "both";
	const queue = yield* bounded(0);
	yield* addFinalizer$1(forkedScope, shutdown(queue));
	let done = 0;
	function onExit(side, cause) {
		done++;
		if (!isDoneCause(cause)) return failCause(queue, cause);
		switch (strategy) {
			case "both": return done === 2 ? failCause(queue, cause) : void_;
			case "left":
			case "right": return side === strategy ? failCause(queue, cause) : void_;
			case "either": return failCause(queue, cause);
		}
	}
	const runSide = (side, channel, scope) => toTransform(channel)(upstream, scope).pipe(flatMap((pull) => pull.pipe(flatMap((value) => offer(queue, value)), forever)), onError((cause) => onExitPrimitive(doneExitFromCause(cause), (exit) => close(scope, exit)).pipe(matchCauseEffect({
		onFailure: (cause) => onExit(side, cause),
		onSuccess: () => onExit(side, cause)
	}))), forkIn(forkedScope));
	yield* runSide("left", left, forkUnsafe(forkedScope));
	yield* runSide("right", right, forkUnsafe(forkedScope));
	return take(queue);
})));
/**
* Splits upstream string chunks into lines, recognizing `\n`, `\r\n`, and
* standalone `\r` as line terminators. The behavior matches
* `String.linesIterator` regardless of how the input is chunked.
*
* **Details**
*
* A line terminator at the very end of the stream does **not** produce a
* trailing empty line (consistent with `String.linesIterator`). Conversely,
* if the stream ends without a terminator the final partial line is still
* emitted.
*
* **Example** (Splitting string chunks into lines)
*
* ```ts import.meta.vitest
* import { Effect, Stream } from "effect"
*
* const result = await Effect.runPromise(Stream.runCollect(
*   Stream.splitLines(Stream.make("hel", "lo\r\nwor", "ld\n"))
* ))
* result // => ["hello", "world"]
* ```
*
* @stability stable
* @category splitting
* @since 2.0.0
*/
const splitLines$1 = () => fromTransform$1((upstream, _scope) => sync(() => {
	let stringBuilder = "";
	let midCRLF = false;
	let done = none();
	function splitLinesArray(chunk) {
		const chunkBuilder = [];
		function pushLine(segment) {
			if (stringBuilder.length === 0) chunkBuilder.push(segment);
			else {
				chunkBuilder.push(stringBuilder + segment);
				stringBuilder = "";
			}
		}
		for (let i = 0; i < chunk.length; i++) {
			const str = chunk[i];
			if (str.length !== 0) {
				let from = 0;
				let indexOfCR = str.indexOf("\r");
				let indexOfLF = str.indexOf("\n");
				if (midCRLF) {
					if (indexOfLF === 0) {
						from = 1;
						indexOfLF = str.indexOf("\n", from);
					}
					midCRLF = false;
				}
				while (indexOfCR !== -1 || indexOfLF !== -1) if (indexOfCR === -1 || indexOfLF !== -1 && indexOfLF < indexOfCR) {
					pushLine(str.substring(from, indexOfLF));
					from = indexOfLF + 1;
					indexOfLF = str.indexOf("\n", from);
				} else {
					pushLine(str.substring(from, indexOfCR));
					if (str.length === indexOfCR + 1) {
						midCRLF = true;
						from = str.length;
						indexOfCR = -1;
					} else {
						from = indexOfCR + (indexOfLF === indexOfCR + 1 ? 2 : 1);
						indexOfCR = str.indexOf("\r", from);
						indexOfLF = str.indexOf("\n", from);
					}
				}
				stringBuilder = stringBuilder + str.substring(from);
			}
		}
		return isReadonlyArrayNonEmpty(chunkBuilder) ? chunkBuilder : null;
	}
	const pullOrFlush = suspend$2(() => {
		if (done._tag === "Some") return done$1(done.value);
		return matchEffect$1(upstream, {
			onSuccess: loop,
			onFailure: failCause$1,
			onDone: (leftover) => {
				done = some(leftover);
				if (stringBuilder.length > 0) {
					const last = stringBuilder;
					stringBuilder = "";
					midCRLF = false;
					return succeed$1([last]);
				}
				return done$1(leftover);
			}
		});
	});
	function loop(chunk) {
		const lines = splitLinesArray(chunk);
		return lines !== null ? succeed$1(lines) : pullOrFlush;
	}
	return pullOrFlush;
}));
/**
* Returns a new channel that pipes the output of this channel into the
* specified channel. The returned channel has the input type of this channel,
* and the output type of the specified channel, terminating with the value of
* the specified channel.
*
* **Example** (Piping one channel into another)
*
* ```ts import.meta.vitest
* import { Channel, Data, Effect } from "effect"
*
* class PipeError extends Data.TaggedError("PipeError")<{
*   readonly stage: string
* }> {}
*
* // Create source and transform channels
* const sourceChannel = Channel.fromIterable([1, 2, 3])
* const transformChannel = Channel.map(sourceChannel, (n: number) => n * 2)
*
* // Pipe the source into the transform
* const pipedChannel = Channel.pipeTo(sourceChannel, transformChannel)
*
* Effect.runSync(Channel.runCollect(pipedChannel)) // => [2, 4, 6]
* ```
*
* @stability stable
* @category sequencing
* @since 2.0.0
*/
const pipeTo = /*#__PURE__*/ dual(2, (self, that) => fromTransform$1((upstream, scope) => flatMap(toTransform(self)(upstream, scope), (upstream) => toTransform(that)(upstream, scope))));
/**
* Constructs a `Channel` from a scoped effect that will result in a
* `Channel` if successful.
*
* **Example** (Unwrapping channel effects)
*
* ```ts import.meta.vitest
* import { Channel, Data, Effect } from "effect"
*
* class UnwrapError extends Data.TaggedError("UnwrapError")<{
*   readonly reason: string
* }> {}
*
* // Create an effect that produces a channel
* const channelEffect = Effect.succeed(
*   Channel.fromIterable([1, 2, 3])
* )
*
* // Unwrap the effect to get the channel
* const unwrappedChannel = Channel.unwrap(channelEffect)
*
* Effect.runSync(Channel.runCollect(unwrappedChannel)) // => [1, 2, 3]
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const unwrap$2 = (channel) => fromTransform$1((upstream, scope) => {
	let pull;
	return succeed$1(suspend$2(() => {
		if (pull) return pull;
		return channel.pipe(provide$4(scope), flatMap((channel) => toTransform(channel)(upstream, scope)), flatMap((pull_) => pull = pull_));
	}));
});
const runWith = (self, f, onHalt) => suspend$2(() => {
	const scope = makeUnsafe$7();
	const makePull = toTransform(self)(done$1(), scope);
	return catchDone(flatMap(makePull, f), onHalt ? onHalt : succeed$1).pipe(onExit((exit) => close(scope, exit)));
});
/**
* Runs a channel and applies an effect to each output element.
*
* **Example** (Running effects for each output)
*
* ```ts import.meta.vitest
* import { Channel, Data, Effect } from "effect"
*
* class ForEachError extends Data.TaggedError("ForEachError")<{
*   readonly element: unknown
* }> {}
*
* // Create a channel with numbers
* const numbersChannel = Channel.fromIterable([1, 2, 3])
*
* // Run forEach to process each element
* const processed: Array<number> = []
* const forEachEffect = Channel.runForEach(
*   numbersChannel,
*   (n) => Effect.sync(() => processed.push(n))
* )
*
* await Effect.runPromise(forEachEffect)
* processed // => [1, 2, 3]
* ```
*
* @stability stable
* @category running
* @since 4.0.0
*/
const runForEach$1 = /*#__PURE__*/ dual(2, (self, f) => runWith(self, (pull) => forever(flatMap(pull, f), { disableYield: true })));
/**
* Runs a channel until the first output element is available, returning it in
* an `Option`.
*
* **Details**
*
* Returns `Option.some` with the first output element, or `Option.none` if the
* channel completes without emitting output.
*
* @stability stable
* @category running
* @since 4.0.0
*/
const runHead$1 = (self) => suspend$2(() => {
	let head = none();
	return runWith(self, (pull) => pull.pipe(asSome, flatMap((head_) => {
		head = head_;
		return done$1();
	})), () => succeed$1(head));
});
/**
* Runs a channel and folds over all output elements with an accumulator.
*
* **Example** (Folding channel output)
*
* ```ts import.meta.vitest
* import { Channel, Data, Effect } from "effect"
*
* class FoldError extends Data.TaggedError("FoldError")<{
*   readonly operation: string
* }> {}
*
* // Create a channel with numbers
* const numbersChannel = Channel.fromIterable([1, 2, 3, 4, 5])
*
* // Fold to calculate sum
* const sumEffect = Channel.runFold(numbersChannel, () => 0, (acc, n) => acc + n)
*
* Effect.runSync(sumEffect) // => 15
* ```
*
* @stability stable
* @category running
* @since 4.0.0
*/
const runFold = /*#__PURE__*/ dual(3, (self, initial, f) => suspend$2(() => {
	let state = initial();
	return runWith(self, (pull) => whileLoop({
		while: constTrue,
		body: () => pull,
		step: (value) => {
			state = f(state, value);
		}
	}), () => succeed$1(state));
}));
/**
* Converts a channel to a Pull within an existing scope.
*
* **Example** (Converting channels to scoped pulls)
*
* ```ts import.meta.vitest
* import { Channel, Data, Effect, Scope } from "effect"
*
* class ScopedPullError extends Data.TaggedError("ScopedPullError")<{
*   readonly reason: string
* }> {}
*
* // Create a channel
* const numbersChannel = Channel.fromIterable([1, 2, 3])
*
* // Convert to Pull with explicit scope
* const scopedPullEffect = Effect.gen(function*() {
*   const scope = yield* Effect.scope
*   const pull = yield* Channel.toPullScoped(numbersChannel, scope)
*   return [yield* pull, yield* pull, yield* pull]
* })
* await Effect.runPromise(Effect.scoped(scopedPullEffect)) // => [1, 2, 3]
* ```
*
* @stability stable
* @category destructors
* @since 4.0.0
*/
const toPullScoped = (self, scope) => toTransform(self)(done$1(), scope);
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/PlatformError.js
/**
* Normalized errors for platform APIs.
*
* Platform services such as file systems, terminals, and sockets use
* `PlatformError` to report host-level failures in a consistent shape. The
* wrapper records whether the problem came from an invalid argument or from the
* operating system, while preserving useful details such as the module, method,
* path, descriptor, description, and original cause when available.
*
* @stability unstable
* @since 4.0.0
*/
const TypeId$12 = "~effect/PlatformError";
/**
* Error data for an invalid argument passed to a platform API.
*
* **When to use**
*
* Use when you need to model caller input rejected before a platform operation
* runs, including invalid-argument reason data.
*
* **Details**
*
* The error records the module and method that rejected the argument, with an
* optional description and cause. It is usually wrapped in `PlatformError`.
*
* @see {@link badArgument} for creating a wrapped `PlatformError` whose reason is `BadArgument`
* @see {@link SystemError} for failures reported by the host platform or operating system
* @see {@link PlatformError} for the wrapper used by most platform APIs
*
* @stability unstable
* @category errors
* @since 4.0.0
*/
var BadArgument = class extends (/*#__PURE__*/ TaggedError("BadArgument")) {
	/**
	* Formats the module, method, and optional description that rejected the argument.
	*
	* **When to use**
	*
	* Use to read the formatted error message for a rejected platform argument.
	*
	* @since 4.0.0
	*/
	get message() {
		return `${this.module}.${this.method}${this.description ? `: ${this.description}` : ""}`;
	}
};
/**
* Error data for a platform or system operation failure.
*
* **When to use**
*
* Use when you need normalized reason data for a platform or system operation
* failure, including the operation details.
*
* **Details**
*
* The error records a normalized `_tag`, the module and method that failed,
* and optional details such as the syscall, path or descriptor, description,
* and original cause. It is usually wrapped in `PlatformError`.
*
* @see {@link systemError} for creating the usual `PlatformError` wrapper from this reason data
* @see {@link BadArgument} for platform API failures caused by rejected caller input before an operation runs
* @see {@link SystemErrorTag} for the normalized tag values stored in `_tag`
*
* @stability unstable
* @category errors
* @since 4.0.0
*/
var SystemError = class extends Error$1 {
	/**
	* Formats the normalized system error tag with operation and path details.
	*
	* **When to use**
	*
	* Use to read the formatted error message for a normalized system failure.
	*
	* @since 4.0.0
	*/
	get message() {
		return `${this._tag}: ${this.module}.${this.method}${this.pathOrDescriptor !== void 0 ? ` (${this.pathOrDescriptor})` : ""}${this.description ? `: ${this.description}` : ""}`;
	}
};
/**
* Tagged error used by platform APIs to report either invalid arguments or
* system-level failures.
*
* **When to use**
*
* Use as the shared error type for platform APIs that expose invalid arguments
* and host or operating-system failures through a single `Effect` error
* channel.
*
* **Details**
*
* The `reason` field contains the underlying `BadArgument` or `SystemError`.
* When that reason has a cause, the cause is preserved on the wrapper.
*
* @see {@link BadArgument} for invalid inputs rejected before an operation runs
* @see {@link SystemError} for failures reported by the host platform or operating system
* @see {@link badArgument} for creating this wrapper from rejected caller input
* @see {@link systemError} for creating this wrapper from a host or operating-system failure
*
* @stability unstable
* @category errors
* @since 4.0.0
*/
var PlatformError = class extends (/*#__PURE__*/ TaggedError("PlatformError")) {
	constructor(reason) {
		if ("cause" in reason) super({
			reason,
			cause: reason.cause
		});
		else super({ reason });
	}
	/**
	* Marks this value as a platform error wrapper for runtime guards.
	*
	* **When to use**
	*
	* Use to identify `PlatformError` values through their runtime type marker.
	*
	* @since 4.0.0
	*/
	[TypeId$12] = TypeId$12;
	get message() {
		return this.reason.message;
	}
};
/**
* Creates a `PlatformError` whose reason is a `SystemError`.
*
* **When to use**
*
* Use to adapt an operating-system or platform failure into the normalized
* platform error model.
*
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const systemError = (options) => new PlatformError(new SystemError(options));
/**
* Creates a `PlatformError` whose reason is a `BadArgument`.
*
* **When to use**
*
* Use to report a platform API rejecting caller input before performing the
* underlying operation.
*
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const badArgument = (options) => new PlatformError(new BadArgument(options));
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/stream.js
const TypeId$11 = "~effect/Stream";
const streamVariance = {
	_R: identity,
	_E: identity,
	_A: identity
};
const Stream = function(channel) {
	this.channel = channel;
};
Stream.prototype = {
	[TypeId$11]: streamVariance,
	pipe() {
		return pipeArguments(this, arguments);
	}
};
/** @internal */
const fromChannel$2 = (channel) => new Stream(channel);
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Sink.js
const TypeId$10 = "~effect/Sink";
const endVoid = /*#__PURE__*/ succeed$1([void 0]);
const sinkVariance = {
	_A: identity,
	_In: identity,
	_L: identity,
	_E: identity,
	_R: identity
};
const SinkProto = {
	[TypeId$10]: sinkVariance,
	pipe() {
		return pipeArguments(this, arguments);
	}
};
/**
* Checks whether a value is a Sink.
*
* **Example** (Checking for a sink)
*
* ```ts import.meta.vitest
* import { Sink } from "effect"
*
* const sink = Sink.never
* const notStream = { data: [1, 2, 3] }
*
* Sink.isSink(sink) // => true
* Sink.isSink(notStream) // => false
* ```
*
* @stability stable
* @category guards
* @since 4.0.0
*/
const isSink = (u) => hasProperty(u, TypeId$10);
/**
* Creates a sink from a `Channel`.
*
* **When to use**
*
* Use to create a `Sink` from a `Channel` that processes non-empty arrays of
* input values.
*
* **Example** (Using channel completion as the sink result)
*
* ```ts import.meta.vitest
* import { Channel, Effect, Sink, Stream } from "effect"
*
* const channel = Channel.identity<readonly [number, ...Array<number>], never, void>().pipe(
*   Channel.drain,
*   Channel.mapDone(() => ["consumed"] as const)
* )
* const sink = Sink.fromChannel(channel)
*
* await Effect.runPromise(Stream.run(Stream.make(1, 2, 3), sink)) // => "consumed"
* ```
*
* @see {@link toChannel} for converting a `Sink` back to a `Channel`
* @stability stable
* @category constructors
* @since 2.0.0
*/
const fromChannel$1 = (channel) => fromTransform((upstream, scope) => toTransform(channel)(upstream, scope).pipe(flatMap(forever({ disableYield: true })), catchDone(succeed$1)));
/**
* Creates a `Sink` from a low-level transform function.
*
* **Details**
*
* The transform receives the upstream pull of non-empty input arrays and the
* active scope, and returns an effect that completes with the sink's `End`
* value.
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const fromTransform = (transform) => {
	const self = Object.create(SinkProto);
	self.transform = transform;
	return self;
};
/**
* Creates a `Channel` from a Sink.
*
* **Example** (Running a sink as a channel)
*
* ```ts import.meta.vitest
* import { Channel, Effect, Sink, Stream } from "effect"
*
* const channel = Stream.toChannel(Stream.make(1, 2, 3)).pipe(
*   Channel.pipeTo(Sink.toChannel(Sink.sum))
* )
*
* await Effect.runPromise(Channel.runDrain(channel)) // => [6]
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const toChannel$1 = (self) => fromTransform$1((upstream, scope) => succeed$1(flatMap(self.transform(upstream, scope), done$1)));
/**
* Consumes and ignores all stream inputs.
*
* **When to use**
*
* Use to consume all upstream input and complete with void when the input
* values and any aggregate result are not needed.
*
* @see {@link count} for consuming all input while returning the number of elements
* @see {@link forEach} for consuming all input while running an effect for each element
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const drain = /*#__PURE__*/ fromTransform((upstream) => catchDone(forever(upstream, { disableYield: true }), () => endVoid));
/**
* A sink that executes the provided effectful function for every item fed
* to it.
*
* **Example** (Running effects for each item)
*
* ```ts import.meta.vitest
* import { Effect, Sink, Stream } from "effect"
*
* const processed: Array<number> = []
* const sink = Sink.forEach((item: number) => Effect.sync(() => processed.push(item)))
*
* // Use it with a stream
* const stream = Stream.make(1, 2, 3)
* await Effect.runPromise(Stream.run(stream, sink))
* processed // => [1, 2, 3]
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const forEach = (f) => forEachArray(forEach$1((_) => f(_), { discard: true }));
/**
* A sink that executes the provided effectful function for every Chunk fed
* to it.
*
* **Example** (Running effects for each chunk)
*
* ```ts import.meta.vitest
* import { Effect, Sink, Stream } from "effect"
*
* const processed: Array<Array<number>> = []
* const sink = Sink.forEachArray((chunk: ReadonlyArray<number>) => Effect.sync(() => processed.push([...chunk])))
*
* // Use it with a stream
* const stream = Stream.make(1, 2, 3, 4, 5)
* await Effect.runPromise(Stream.run(stream, sink))
* processed // => [[1, 2, 3, 4, 5]]
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const forEachArray = (f) => fromTransform((upstream) => upstream.pipe(flatMap(f), forever({ disableYield: true }), catchDone(() => endVoid)));
/**
* Creates a sink produced from a scoped effect.
*
* **Example** (Unwrapping a sink effect)
*
* ```ts import.meta.vitest
* import { Effect, Sink, Stream } from "effect"
*
* // Create a sink from an effect that produces a sink
* const processed: Array<number> = []
* const sinkEffect = Effect.succeed(
*   Sink.forEach((item: number) => Effect.sync(() => processed.push(item)))
* )
* const sink = Sink.unwrap(sinkEffect)
*
* // Use it with a stream
* const stream = Stream.make(1, 2, 3)
* await Effect.runPromise(Stream.run(stream, sink))
* processed // => [1, 2, 3]
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const unwrap$1 = (effect) => fromChannel$1(unwrap$2(map$3(effect, toChannel$1)));
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Stream.js
/**
* Describes effectful sources that emit values over time.
*
* A `Stream<A, E, R>` can emit many `A` values, fail with `E`, and require
* services `R` while it is being consumed. Streams are useful for data that is
* pulled in steps, such as values from collections, queues, pubsubs, schedules,
* callbacks, async iterables, or platform streams. The APIs here cover the full
* stream lifecycle: create a stream, transform or combine it, control buffering
* and timing, handle failures, and finally consume it.
*
* @stability stable
* @since 2.0.0
*/
/**
* Runtime identifier stored on `Stream` values and used by `isStream` to
* recognize them.
*
* **Details**
*
* This marker is part of the runtime representation of `Stream` values. Prefer
* `isStream` when narrowing unknown values.
*
* @see {@link isStream} for the public guard that checks this identifier
*
* @stability stable
* @category type IDs
* @since 4.0.0
*/
const TypeId$9 = "~effect/Stream";
/**
* Checks whether a value is a Stream.
*
* **Example** (Checking whether a value is a Stream)
*
* ```ts import.meta.vitest
* import { Stream } from "effect"
*
* Stream.isStream(Stream.make(1, 2, 3)) // => true
* Stream.isStream({ data: [1, 2, 3] }) // => false
* ```
*
* @stability stable
* @category guards
* @since 4.0.0
*/
const isStream = (u) => hasProperty(u, TypeId$9);
/**
* Creates a stream from a array-emitting `Channel`.
*
* **Example** (Creating a stream from an array-emitting channel)
*
* ```ts import.meta.vitest
* import { Channel, Effect, Stream } from "effect"
*
* const channel = Channel.succeed([1, 2, 3] as const)
* const stream = Stream.fromChannel(channel)
* await Effect.runPromise(Stream.runCollect(stream)) // => [1, 2, 3]
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const fromChannel = fromChannel$2;
/**
* Creates a stream from a pull effect, such as one produced by `Stream.toPull`.
*
* **Details**
*
* A pull effect yields chunks on demand and completes when the upstream stream ends.
* See `Stream.toPull` for a matching producer.
*
* **Example** (Creating a stream from a pull effect)
*
* ```ts import.meta.vitest
* import { Effect, Stream } from "effect"
*
* const program = Effect.scoped(
*   Effect.gen(function*() {
*     const source = Stream.make(1, 2, 3)
*     const pull = yield* Stream.toPull(source)
*     const stream = Stream.fromPull(Effect.succeed(pull))
*     return yield* Stream.runCollect(stream)
*   })
* )
*
* await Effect.runPromise(program) // => [1, 2, 3]
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const fromPull = (pull) => fromChannel(fromPull$1(pull));
/**
* Derives a stream by transforming its pull effect.
*
* **Example** (Transforming a pull effect)
*
* ```ts import.meta.vitest
* import { Effect, Stream } from "effect"
*
* const stream = Stream.make(1, 2, 3)
*
* const transformed = Stream.transformPull(stream, (pull) => Effect.succeed(pull))
*
* await Effect.runPromise(Stream.runCollect(transformed)) // => [1, 2, 3]
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const transformPull = (self, f) => fromChannel(fromTransform$1((_, scope) => flatMap(toPullScoped(self.channel, scope), (pull) => f(pull, scope))));
/**
* Creates a channel from a stream.
*
* **Example** (Converting a stream to a channel)
*
* ```ts import.meta.vitest
* import { Channel, Effect, Stream } from "effect"
*
* const channel = Stream.toChannel(Stream.make(1, 2, 3))
* const values = await Effect.runPromise(Channel.runCollect(channel))
* values.flat() // => [1, 2, 3]
* ```
*
* @stability stable
* @category destructors
* @since 2.0.0
*/
const toChannel = (stream) => stream.channel;
/**
* Creates a stream from a callback that can emit values into a queue.
*
* **When to use**
*
* Use when you need callback-based code to emit stream values by offering to a
* `Queue`, or signal stream completion through the `Queue` module APIs.
*
* By default it uses an "unbounded" buffer size.
* You can customize the buffer size and strategy by passing an object as the
* second argument with the `bufferSize` and `strategy` fields.
*
* **Example** (Creating a stream from a callback that can emit values into a queue)
*
* ```ts import.meta.vitest
* import { Effect, Queue, Stream } from "effect"
*
* const stream = Stream.callback<number>((queue) =>
*   Effect.sync(() => {
*     // Emit values to the stream
*     Queue.offerUnsafe(queue, 1)
*     Queue.offerUnsafe(queue, 2)
*     Queue.offerUnsafe(queue, 3)
*     // Signal completion
*     Queue.endUnsafe(queue)
*   })
* )
*
* await Effect.runPromise(Stream.runCollect(stream)) // => [1, 2, 3]
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const callback = (f, options) => fromChannel(callbackArray(f, options));
/**
* Creates an empty stream.
*
* **Example** (Creating an empty stream)
*
* ```ts import.meta.vitest
* import { Effect, Stream } from "effect"
*
* await Effect.runPromise(Stream.runCollect(Stream.empty)) // => []
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const empty = /*#__PURE__*/ fromChannel(empty$1);
/**
* Creates a lazily constructed stream.
*
* **Details**
*
* The stream factory is evaluated each time the stream is run.
*
* **Example** (Creating a lazily constructed stream)
*
* ```ts import.meta.vitest
* import { Effect, Stream } from "effect"
*
* await Effect.runPromise(Stream.suspend(() => Stream.make(1, 2, 3)).pipe(Stream.runCollect)) // => [1, 2, 3]
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const suspend = (stream) => fromChannel(suspend$1(() => stream().channel));
/**
* Creates a stream that pulls values from a `Queue.Dequeue`.
*
* **Details**
*
* The stream emits non-empty batches of queued values and ends when the queue
* fails with `Cause.Done`; other queue failures are propagated.
*
* **Example** (Creating a stream from a queue of values)
*
* ```ts import.meta.vitest
* import { Cause, Effect, Queue, Stream } from "effect"
*
* const program = Effect.gen(function*() {
*   const queue = yield* Queue.unbounded<number, Cause.Done>()
*   yield* Queue.offer(queue, 1)
*   yield* Queue.offer(queue, 2)
*   yield* Queue.offer(queue, 3)
*   yield* Queue.end(queue)
*
*   const stream = Stream.fromQueue(queue)
*   const values = yield* Stream.runCollect(stream)
*   values // => [1, 2, 3]
* })
*
* await Effect.runPromise(program)
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const fromQueue = (queue) => fromChannel(fromQueueArray(queue));
/**
* Creates a stream produced from an `Effect`.
*
* **Example** (Unwrapping a stream effect)
*
* ```ts import.meta.vitest
* import { Effect, Stream } from "effect"
*
* const effect = Effect.succeed(Stream.make(1, 2, 3))
*
* const stream = Stream.unwrap(effect)
*
* const program = Effect.gen(function*() {
*   const chunk = yield* Stream.runCollect(stream)
*   chunk // => [ 1, 2, 3 ]
* })
* await Effect.runPromise(program)
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const unwrap = (effect) => fromChannel(unwrap$2(map$3(effect, toChannel)));
/**
* Transforms the elements of this stream using the supplied function.
*
* **Example** (Mapping stream values)
*
* ```ts import.meta.vitest
* import { Effect, Option, Stream } from "effect"
*
* const stream = Stream.fromArray([1, 2, 3]).pipe(Stream.map((n, i) => n + i))
* await Effect.runPromise(Stream.runCollect(stream)) // => [1, 3, 5]
* ```
*
* @stability stable
* @category mapping
* @since 2.0.0
*/
const map$1 = /*#__PURE__*/ dual(2, (self, f) => suspend(() => {
	let i = 0;
	return fromChannel(map$2(self.channel, map$6((o) => f(o, i++))));
}));
/**
* Merges two streams, emitting elements from both as they arrive.
*
* **Details**
*
* By default, the merged stream ends when both streams end. Use
* `haltStrategy` to change the termination behavior.
*
* **Example** (Merging stream values)
*
* ```ts import.meta.vitest
* import { Effect, Stream } from "effect"
*
* const fast = Stream.make(1, 2, 3)
* const slow = Stream.fromEffect(Effect.delay(Effect.succeed(4), "50 millis"))
*
* const program = Effect.gen(function*() {
*   const result = yield* Stream.runCollect(Stream.merge(fast, slow))
*   result // => [ 1, 2, 3, 4 ]
* })
*
* await Effect.runPromise(program)
* ```
*
* @stability stable
* @category merging
* @since 2.0.0
*/
const merge = /*#__PURE__*/ dual((args) => isStream(args[0]) && isStream(args[1]), (self, that, options) => fromChannel(merge$1(toChannel(self), toChannel(that), options)));
/**
* Filters a stream to the elements that satisfy a predicate.
*
* **Example** (Filtering stream values)
*
* ```ts import.meta.vitest
* import { Effect, Stream } from "effect"
*
* const program = Effect.gen(function*() {
*   const stream = Stream.make(1, 2, 3, 4).pipe(
*     Stream.filter((n) => n % 2 === 0)
*   )
*   const values = yield* Stream.runCollect(stream)
*   values // => [ 2, 4 ]
* })
*
* await Effect.runPromise(program)
* ```
*
* @stability stable
* @category filtering
* @since 2.0.0
*/
const filter = /*#__PURE__*/ dual(2, (self, predicate) => fromChannel(filterArray(toChannel(self), predicate)));
/**
* Applies a sink transducer to the stream and emits each sink result.
*
* **Example** (Transducing with a sink)
*
* ```ts import.meta.vitest
* import { Effect, Sink, Stream } from "effect"
*
* const program = Effect.gen(function* () {
*   const result = yield* Stream.make(1, 2, 3, 4).pipe(
*     Stream.transduce(Sink.take(2)),
*     Stream.runCollect
*   )
*
*   result // => [ [ 1, 2 ], [ 3, 4 ], [] ]
* })
* await Effect.runPromise(program)
* ```
*
* @stability stable
* @category aggregation
* @since 2.0.0
*/
const transduce = /*#__PURE__*/ dual(2, (self, sink) => transformPull(self, (upstream, scope) => sync(() => {
	let done;
	let leftover;
	const upstreamWithLeftover = suspend$2(() => {
		if (leftover !== void 0) {
			const chunk = leftover;
			leftover = void 0;
			return succeed$1(chunk);
		}
		return upstream;
	}).pipe(catch_((error) => {
		done = fail$3(error);
		return done$1();
	}));
	const pull = map$3(suspend$2(() => sink.transform(upstreamWithLeftover, scope)), ([value, leftover_]) => {
		leftover = leftover_;
		return of(value);
	});
	return suspend$2(() => done ? done : pull);
})));
/**
* Decodes Uint8Array chunks into strings using TextDecoder with an optional encoding.
*
* **Example** (Decoding Uint8Array chunks into strings using TextDecoder with an optional encoding)
*
* ```ts import.meta.vitest
* import { Effect, Stream } from "effect"
*
* const encoder = new TextEncoder()
* const stream = Stream.make(
*   encoder.encode("Hello"),
*   encoder.encode(" World")
* )
*
* const program = Effect.gen(function*() {
*   const decoded = yield* stream.pipe(
*     Stream.decodeText,
*     Stream.runCollect
*   )
*   decoded // => [ 'Hello', ' World' ]
* })
*
* await Effect.runPromise(program)
* ```
*
* @stability stable
* @category text
* @since 2.0.0
*/
const decodeText = /*#__PURE__*/ dual((args) => isStream(args[0]), (self, options) => suspend(() => {
	const decoder = new TextDecoder(options?.encoding);
	return map$1(self, (chunk) => decoder.decode(chunk, { stream: true }));
}));
/**
* Encodes a stream of strings into UTF-8 `Uint8Array` chunks.
*
* **Example** (Encoding a stream of strings into UTF-8 Uint8Array chunks)
*
* ```ts import.meta.vitest
* import { Effect, Stream } from "effect"
*
* const stream = Stream.make("Hello", " ", "World")
* const program = Effect.gen(function*() {
*   const encoded = Stream.encodeText(stream)
*   const chunks = yield* Stream.runCollect(encoded)
*   const bytes = chunks.map((chunk) => [...chunk])
*   bytes // => [ [ 72, 101, 108, 108, 111 ], [ 32 ], [ 87, 111, 114, 108, 100 ] ]
* })
*
* await Effect.runPromise(program)
* ```
*
* @stability stable
* @category text
* @since 2.0.0
*/
const encodeText = (self) => suspend(() => {
	const encoder = new TextEncoder();
	return map$1(self, (chunk) => encoder.encode(chunk));
});
/**
* Splits a stream of strings into lines, handling `\n`, `\r`, and `\r\n` delimiters across chunks.
*
* **Example** (Splitting streamed text into lines)
*
* ```ts import.meta.vitest
* import { Effect, Stream } from "effect"
*
* await Effect.runPromise(Effect.gen(function* () {
*   const lines = yield* Stream.runCollect(
*     Stream.make("a\nb\r\n", "c\n").pipe(Stream.splitLines)
*   )
*   lines // => [ 'a', 'b', 'c' ]
* }))
* ```
*
* @stability stable
* @category text
* @since 2.0.0
*/
const splitLines = (self) => self.channel.pipe(pipeTo(splitLines$1()), fromChannel);
/**
* Runs a stream with a sink and returns the sink result.
*
* **Example** (Running a stream with a sink)
*
* ```ts import.meta.vitest
* import { Effect, Sink, Stream } from "effect"
*
* const program = Stream.run(Stream.make(1, 2, 3), Sink.sum)
*
* await Effect.runPromise(program) // => 6
* ```
*
* @stability stable
* @category destructors
* @since 2.0.0
*/
const run$3 = /*#__PURE__*/ dual(2, (self, sink) => scopedWith((scope) => toPullScoped(self.channel, scope).pipe(flatMap((upstream) => sink.transform(upstream, scope)), map$3(([a]) => a))));
/**
* Runs the stream and collects all elements into an array.
*
* **Example** (Collecting stream values)
*
* ```ts import.meta.vitest
* import { Effect, Stream } from "effect"
*
* const stream = Stream.make(1, 2, 3, 4, 5)
*
* const program = Effect.gen(function*() {
*   const collected = yield* Stream.runCollect(stream)
*   collected // => [ 1, 2, 3, 4, 5 ]
* })
*
* await Effect.runPromise(program)
* ```
*
* @stability stable
* @category destructors
* @since 2.0.0
*/
const runCollect = (self) => runFold(self.channel, () => [], (acc, chunk) => {
	for (let i = 0; i < chunk.length; i++) acc.push(chunk[i]);
	return acc;
});
/**
* Runs the stream and returns the first element as an `Option`.
*
* **Example** (Getting the first stream value)
*
* ```ts import.meta.vitest
* import { Effect, Option, Stream } from "effect"
*
* const program = Effect.gen(function*() {
*   const head = yield* Stream.runHead(Stream.make(1, 2, 3))
*   Option.getOrThrow(head) // => 1
* })
*
* await Effect.runPromise(program)
* ```
*
* @stability stable
* @category destructors
* @since 2.0.0
*/
const runHead = (self) => map$3(runHead$1(self.channel), map$9(getUnsafe(0)));
/**
* Runs the provided effectful callback for each element of the stream.
*
* **Example** (Running an effect for each value)
*
* ```ts import.meta.vitest
* import { Effect, Stream } from "effect"
*
* const stream = Stream.make(1, 2, 3)
* const values: Array<string> = []
*
* const program = Effect.gen(function*() {
*   yield* Stream.runForEach(stream, (n) => Effect.sync(() => values.push(`Processing: ${n}`)))
* })
*
* await Effect.runPromise(program)
* values // => ["Processing: 1", "Processing: 2", "Processing: 3"]
* ```
*
* @stability stable
* @category destructors
* @since 2.0.0
*/
const runForEach = /*#__PURE__*/ dual(2, (self, f) => runForEach$1(self.channel, (arr) => {
	let i = 0;
	return whileLoop({
		while: () => i < arr.length,
		body: () => f(arr[i++]),
		step: constVoid
	});
}));
/**
* Concatenates all emitted strings into a single string.
*
* **Example** (Joining strings from a stream)
*
* ```ts import.meta.vitest
* import { Effect, Stream } from "effect"
*
* const stream = Stream.make("Hello", " ", "World", "!")
* const program = Effect.gen(function*() {
*   const text = yield* Stream.mkString(stream)
*   text // => "Hello World!"
* })
*
* await Effect.runPromise(program)
* ```
*
* @stability stable
* @category destructors
* @since 2.0.0
*/
const mkString = (self) => runFold(self.channel, () => "", (acc, chunk) => acc + chunk.join(""));
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/FileSystem.js
/**
* Defines the portable file system service for Effect programs.
*
* `FileSystem` is the boundary between Effect code and the host file system.
* Platform packages provide concrete layers, while this module defines the
* operations for reading, writing, inspecting, streaming, and watching files.
* Operations return `Effect`, `Stream`, or `Sink` values and fail with
* `PlatformError`. The module also includes file handles, open flags, watch
* events, and the watch backend service.
*
* @stability unstable
* @since 4.0.0
*/
const TypeId$8 = "~effect/FileSystem";
/**
* Service tag for platform file-system operations.
*
* **When to use**
*
* Use to access or provide operations for files, directories, permissions,
* streams, and sinks through the Effect context.
*
* **Details**
*
* This key is used to provide and access the FileSystem service in the Effect context.
*
* **Example** (Accessing and providing FileSystem)
*
* ```ts import.meta.vitest
* import { Effect, FileSystem } from "effect"
*
* const customFs = FileSystem.makeNoop({
*   exists: () => Effect.succeed(true),
*   readFileString: () => Effect.succeed("contents")
* })
*
* // Access the FileSystem service
* const program = Effect.gen(function*() {
*   const fs = yield* FileSystem.FileSystem
*
*   const exists = yield* fs.exists("./data.txt")
*   return exists ? yield* fs.readFileString("./data.txt") : undefined
* })
*
* const withCustomFs = Effect.provideService(
*   program,
*   FileSystem.FileSystem,
*   customFs
* )
* Effect.runSync(withCustomFs) // => "contents"
* ```
*
* @stability unstable
* @category services
* @since 4.0.0
*/
const FileSystem = /*#__PURE__*/ Service("effect/FileSystem");
/**
* Creates a FileSystem implementation from a partial implementation.
*
* **When to use**
*
* Use to build a concrete `FileSystem` service from platform-specific core
* operations while deriving the convenience methods that can be implemented
* from them.
*
* **Details**
*
* This function takes a partial FileSystem implementation and automatically provides
* default implementations for `exists`, `readFileString`, `stream`, `sink`, and
* `writeFileString` methods based on the provided core methods.
*
* @see {@link makeNoop} for a testing stub that accepts method overrides without requiring a complete implementation
* @see {@link layerNoop} for providing a no-op `FileSystem` as a `Layer` in tests
*
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const make$12 = (impl) => FileSystem.of({
	...impl,
	[TypeId$8]: TypeId$8,
	exists: (path) => pipe(impl.access(path), as(true), catchTag("PlatformError", (e) => e.reason._tag === "NotFound" ? succeed$1(false) : fail$2(e))),
	readFileString: (path, encoding) => flatMap(impl.readFile(path), (_) => try_({
		try: () => new TextDecoder(encoding).decode(_),
		catch: (cause) => badArgument({
			module: "FileSystem",
			method: "readFileString",
			description: "invalid encoding",
			cause
		})
	})),
	stream: fnUntraced(function* (path, options) {
		const file = yield* impl.open(path, { flag: "r" });
		const offset = options?.offset === void 0 ? void 0 : fromInputUnsafe(options.offset);
		if (offset) yield* file.seek(offset, "start");
		const bytesToRead = options?.bytesToRead === void 0 ? void 0 : fromInputUnsafe(options.bytesToRead);
		let totalBytesRead = BigInt(0);
		const chunkSize = Number(BigInt(options?.chunkSize ?? 65536));
		const readChunk = file.readAlloc(chunkSize);
		return fromPull(succeed$1(flatMap(suspend$2(() => {
			if (bytesToRead !== void 0 && bytesToRead <= totalBytesRead) return done$1();
			return bytesToRead !== void 0 && bytesToRead - totalBytesRead < chunkSize ? file.readAlloc(Number(bytesToRead - totalBytesRead)) : readChunk;
		}), match$3({
			onNone: () => done$1(),
			onSome: (buf) => {
				totalBytesRead += BigInt(buf.length);
				return succeed$1(of(buf));
			}
		}))));
	}, unwrap),
	sink: (path, options) => pipe(impl.open(path, {
		...options,
		flag: options?.flag ?? "w"
	}), map$3((file) => forEach((_) => file.writeAll(_))), unwrap$1),
	writeFileString: (path, data, options) => flatMap(try_({
		try: () => new TextEncoder().encode(data),
		catch: (cause) => badArgument({
			module: "FileSystem",
			method: "writeFileString",
			description: "could not encode string",
			cause
		})
	}), (_) => impl.writeFile(path, _, options))
});
/**
* Runtime type identifier attached to `FileSystem.File` handles and used by
* `isFile` to recognize them.
*
* **Details**
*
* This marker is part of the runtime representation of file handles. Prefer
* `isFile` when narrowing unknown values.
*
* @see {@link File} for the open file handle shape that carries this marker
* @see {@link isFile} for the public guard that checks this marker
*
* @stability unstable
* @category type IDs
* @since 4.0.0
*/
const FileTypeId = "~effect/FileSystem/File";
/**
* Service key for file system watch backend implementations.
*
* **Details**
*
* This service provides the low-level file watching capabilities that can be
* implemented differently on various platforms (e.g., inotify on Linux,
* FSEvents on macOS, etc.).
*
* **Example** (Providing a custom watch backend)
*
* ```ts import.meta.vitest
* import { Effect, FileSystem, Option, Stream } from "effect"
*
* // Custom watch backend implementation
* const customWatchBackend = {
*   register: (path: string, stat: FileSystem.File.Info) => {
*     // Implementation would depend on platform
*     return Option.some(Stream.empty) // Placeholder implementation
*   }
* }
*
* const program = Effect.gen(function*() {
*   const backend = yield* FileSystem.WatchBackend
*   return Option.isSome(
*     backend.register("./directory", { type: "Directory" } as FileSystem.File.Info)
*   )
* })
*
* const withCustomBackend = Effect.provideService(
*   program,
*   FileSystem.WatchBackend,
*   customWatchBackend
* )
* Effect.runSync(withCustomBackend) // => true
* ```
*
* @stability unstable
* @category services
* @since 4.0.0
*/
var WatchBackend = class extends (/*#__PURE__*/ Service()("effect/FileSystem/WatchBackend")) {};
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Path.js
/**
* Provides path operations through the Effect environment.
*
* The `Path` service works with file system paths without tying code to one
* concrete platform module. It exposes common operations such as joining,
* normalizing, parsing, formatting, resolving, and converting paths to or from
* file URLs. This module includes the service interface, parsed path type,
* service tag, runtime marker, and built-in POSIX path layer.
*
* @stability unstable
* @since 4.0.0
*/
/**
* Runtime type identifier used to mark implementations of the `Path` service.
*
* **Details**
*
* The marker is the exact string stored on `Path` service implementations.
* Most code should depend on the `Path` service instead of inspecting this
* value directly.
*
* @see {@link layer} for the built-in POSIX `Path` service layer
*
* @stability unstable
* @category type IDs
* @since 4.0.0
*/
const TypeId$7 = "~effect/Path";
/**
* Service tag for accessing the current `Path` implementation.
*
* **When to use**
*
* Use when you need path operations supplied by an effect's environment.
*
* **Example** (Providing a custom Path service)
*
* ```ts import.meta.vitest
* import { Effect, Layer, Path } from "effect"
*
* // Create a custom path implementation
* const customPath: Path.Path = {
*   [Path.TypeId]: Path.TypeId,
*   sep: "/",
*   basename: (path: string, suffix?: string) => {
*     const base = path.split("/").pop() || ""
*     return suffix && base.endsWith(suffix)
*       ? base.slice(0, -suffix.length)
*       : base
*   },
*   dirname: (path: string) => path.split("/").slice(0, -1).join("/") || "/",
*   extname: (path: string) => {
*     const match = path.match(/\.[^.]*$/)
*     return match ? match[0] : ""
*   },
*   format: (pathObject) => {
*     const dir = pathObject.dir || ""
*     const name = pathObject.name || ""
*     const ext = pathObject.ext || ""
*     return dir ? `${dir}/${name}${ext}` : `${name}${ext}`
*   },
*   fromFileUrl: (url: URL) => Effect.succeed(url.pathname),
*   isAbsolute: (path: string) => path.startsWith("/"),
*   join: (...paths: ReadonlyArray<string>) => paths.join("/"),
*   normalize: (path: string) => path.replace(/\/+/g, "/"),
*   parse: (path: string) => ({
*     root: path.startsWith("/") ? "/" : "",
*     dir: path.split("/").slice(0, -1).join("/") || "/",
*     base: path.split("/").pop() || "",
*     ext: path.match(/\.[^.]*$/)?.[0] || "",
*     name: path.split("/").pop()?.replace(/\.[^.]*$/, "") || ""
*   }),
*   relative: (from: string, to: string) => to.replace(from, ""),
*   resolve: (...pathSegments: ReadonlyArray<string>) => pathSegments.join("/"),
*   toFileUrl: (path: string) => Effect.succeed(new URL(`file://${path}`)),
*   toNamespacedPath: (path: string) => path
* }
*
* // Provide the path service
* const customPathLayer = Layer.succeed(Path.Path)(customPath)
*
* const program = Effect.gen(function*() {
*   const path = yield* Path.Path
*   return path.join("home", "user", "file.txt")
* })
*
* // Run with custom path implementation
* Effect.runSync(Effect.provide(program, customPathLayer)) // => "home/user/file.txt"
* ```
*
* @stability unstable
* @category services
* @since 4.0.0
*/
const Path$1 = /*#__PURE__*/ Service("effect/Path");
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/ConfigProvider.js
/**
* Data sources used by `Config` to load raw configuration values. A
* `ConfigProvider` reads paths from places such as environment variables,
* JavaScript objects, `.env` contents, or directories, and returns a uniform
* `Node` shape that config schemas can decode. The module also includes helpers
* for composing providers, changing paths, and installing providers through
* layers.
*
* @stability stable
* @since 4.0.0
*/
/**
* Creates a `Value` node representing a terminal string leaf.
*
* **When to use**
*
* Use when building nodes inside a custom `ConfigProvider`'s `get`
* callback.
*
* **Details**
*
* The function returns a new plain object.
*
* **Example** (Creating a value node)
*
* ```ts import.meta.vitest
* import { ConfigProvider } from "effect"
*
* ConfigProvider.makeValue("3000") // => { _tag: "Value", value: "3000" }
* ```
*
* @see {@link makeRecord} – for object-like containers
* @see {@link makeArray} – for array-like containers
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
function makeValue(value) {
	return {
		_tag: "Value",
		value
	};
}
/**
* Creates a `Record` node representing an object-like container with known
* child keys.
*
* **When to use**
*
* Use when you need to describe a directory or JSON object inside a custom
* provider.
*
* **Details**
*
* The optional `value` allows a node to be both a container and a leaf at the
* same time (for example, an env var `A=x` that also has children `A_FOO` and
* `A_BAR`).
*
* **Example** (Creating a record node)
*
* ```ts import.meta.vitest
* import { ConfigProvider } from "effect"
*
* const node = ConfigProvider.makeRecord(new Set(["host", "port"]))
* node._tag // => "Record"
* if (node._tag === "Record") {
*   node.keys // => new Set(["host", "port"])
*   node.value // => undefined
* }
* ```
*
* @see {@link makeValue} – for terminal leaves
* @see {@link makeArray} – for array-like containers
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
function makeRecord(keys, value) {
	return {
		_tag: "Record",
		keys,
		value
	};
}
/**
* Creates an `Array` node representing an indexed container with a known
* length.
*
* **When to use**
*
* Use when you need to describe a JSON array or numerically indexed env vars
* inside a custom provider.
*
* **Details**
*
* The optional `value` allows a node to be both a container and a leaf at the
* same time.
*
* **Example** (Creating an array node)
*
* ```ts import.meta.vitest
* import { ConfigProvider } from "effect"
*
* ConfigProvider.makeArray(3) // => { _tag: "Array", length: 3, value: undefined }
* ```
*
* @see {@link makeValue} – for terminal leaves
* @see {@link makeRecord} – for object-like containers
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
function makeArray(length, value) {
	return {
		_tag: "Array",
		length,
		value
	};
}
/**
* Context reference for the active raw configuration provider, registered in the context with a
* default value of `fromEnv()`. Because it is a `Context.Reference`, it is
* available without explicit provision; `Config` schemas automatically resolve
* it.
*
* **When to use**
*
* Use to override the active raw configuration provider for an entire program,
* or retrieve the current provider inside an Effect.
*
* **Example** (Providing a custom provider)
*
* ```ts import.meta.vitest
* import { ConfigProvider, Effect } from "effect"
*
* const provider = ConfigProvider.fromUnknown({ port: 8080 })
*
* const program = Effect.gen(function*() {
*   const current = yield* ConfigProvider.ConfigProvider
*   return current
* }).pipe(
*   Effect.provideService(ConfigProvider.ConfigProvider, provider)
* )
*
* Effect.runSync(program) === provider // => true
* ```
*
* @see {@link layer} – install a provider as a Layer
* @see {@link layerAdd} – add a fallback provider as a Layer
*
* @stability stable
* @category services
* @since 4.0.0
*/
const ConfigProvider = /*#__PURE__*/ Reference("effect/ConfigProvider", { defaultValue: () => fromEnv() });
const Proto$5 = {
	...PipeInspectableProto,
	toJSON() {
		return { _id: "ConfigProvider" };
	}
};
const identityPath = (path) => path;
function makeProvider(load, mapInput) {
	const self = Object.create(Proto$5);
	self.load = load;
	self.mapInput = mapInput;
	return self;
}
function makeSource(get, transform) {
	return makeProvider((path) => get(transform(path)), (f) => makeSource(get, (path) => f(transform(path))));
}
/**
* Creates a `ConfigProvider` from a raw lookup function.
*
* **When to use**
*
* Use when implementing a provider backed by a custom store, such as a
* database, remote API, or in-memory map.
*
* **Details**
*
* The `get` callback receives a `Path` and must return
* `Effect<Node | undefined, SourceError>`. Return `undefined` when the path does
* not exist, a `Node` when it does, and fail with `SourceError` only when the
* source cannot be read.
*
* Providers created by `make` also implement the path-transformation
* capability used by {@link mapInput}, {@link constantCase}, and
* {@link nested}.
*
* **Example** (Creating a simple in-memory provider)
*
* ```ts import.meta.vitest
* import { ConfigProvider, Effect } from "effect"
*
* const data: Record<string, string> = {
*   host: "localhost",
*   port: "5432"
* }
*
* const provider = ConfigProvider.make((path) => {
*   const key = path.join(".")
*   const value = data[key]
*   return Effect.succeed(
*     value !== undefined ? ConfigProvider.makeValue(value) : undefined
*   )
* })
*
* Effect.runSync(provider.load(["host"])) // => ConfigProvider.makeValue("localhost")
* ```
*
* @see {@link fromEnv} – pre-built provider for environment variables
* @see {@link fromUnknown} – pre-built provider for JSON objects
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
function make$11(get) {
	return makeSource(get, identityPath);
}
function emptyStringAsMissing(value, preserveEmptyStrings) {
	return value === "" && !preserveEmptyStrings ? void 0 : value;
}
/**
* Creates a `ConfigProvider` backed by an explicit environment record.
*
* **When to use**
*
* Use when a restricted runtime cannot evaluate the automatic environment
* detection performed by {@link fromEnv}, or whenever the environment record
* must be supplied explicitly.
*
* **Details**
*
* `undefined` values are ignored. Path lookup and child discovery otherwise
* use the same environment-variable semantics as {@link fromEnv}.
*
* Environment variable names are captured at construction time to establish
* record keys and array lengths. The supplied record remains live for value
* lookups, so updates to known paths are observed by later loads. Keys added
* after construction can be loaded directly, but do not appear in captured
* parent record keys or array lengths.
*
* Literal empty strings are treated as missing values by default. Pass
* `{ preserveEmptyStrings: true }` to keep empty strings as explicit values.
*
* @see {@link fromEnv} – automatically reads the runtime environment
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
function fromEnvRecord(env, options) {
	const preserveEmptyStrings = options?.preserveEmptyStrings === true;
	const trie = buildEnvTrie(env);
	return make$11((path) => succeed$1(nodeAtEnv(trie, env, path, preserveEmptyStrings)));
}
/**
* Creates a `ConfigProvider` backed by environment variables.
*
* **When to use**
*
* Use to read configuration from `process.env`, which is the default when no
* provider is explicitly set, or pass a custom env record for testing.
*
* **Details**
*
* Path segments are joined with `_` for direct lookup, and env var names are
* also split on `_` to build a trie for child key discovery. This means
* `DATABASE_HOST=localhost` is accessible at both path `["DATABASE_HOST"]`
* and `["DATABASE", "HOST"]`. If all immediate children of a trie node have
* purely numeric names, the node is reported as an `Array`; otherwise as a
* `Record`.
*
* The default environment merges `process.env` and `import.meta.env` (when
* available). Override by passing `{ env: { ... } }`.
*
* Literal empty strings are treated as missing values when loaded as values by
* default. Pass `{ preserveEmptyStrings: true }` to keep empty strings as
* explicit values. Child discovery still reflects the environment variable
* names present in the source.
*
* Never fails with `SourceError` — all lookups are synchronous.
*
* **Example** (Reading from a custom env record)
*
* ```ts import.meta.vitest
* import { Config, ConfigProvider, Effect } from "effect"
*
* const provider = ConfigProvider.fromEnv({
*   env: {
*     DATABASE_HOST: "localhost",
*     DATABASE_PORT: "5432"
*   }
* })
*
* const host = Config.String("HOST").parse(
*   provider.pipe(ConfigProvider.nested("DATABASE"))
* )
*
* Effect.runSync(host) // => "localhost"
* ```
*
* @see {@link fromUnknown} – for JSON objects
* @see {@link fromEnvRecord} – for explicit records in restricted runtimes
* @see {@link constantCase} – bridge camelCase keys to SCREAMING_SNAKE_CASE
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
function fromEnv(options) {
	return fromEnvRecord(options?.env ?? {
		...globalThis.process?.env,
		...import.meta.env
	}, { preserveEmptyStrings: options?.preserveEmptyStrings });
}
function buildEnvTrie(env) {
	const trie = {};
	for (const [name, value] of Object.entries(env)) {
		if (value === void 0) continue;
		const segments = name.split("_");
		let node = trie;
		for (const seg of segments) {
			const children = node.children ??= Object.create(null);
			node = children[seg] ??= {};
		}
	}
	return trie;
}
function nodeAtEnv(trie, env, path, preserveEmptyStrings) {
	const key = path.map(String).join("_");
	const leafValue = emptyStringAsMissing(Object.hasOwn(env, key) ? env[key] : void 0, preserveEmptyStrings);
	const trieNode = trieNodeAt(trie, path);
	const children = trieNode?.children ? Object.keys(trieNode.children) : [];
	if (children.length === 0) return leafValue === void 0 ? void 0 : makeValue(leafValue);
	if (children.every(isCanonicalArrayIndex)) return makeArray(Math.max(...children.map((k) => parseInt(k, 10))) + 1, leafValue);
	return makeRecord(new Set(children), leafValue);
}
function trieNodeAt(root, path) {
	if (path.length === 0) return root;
	let node = root;
	for (const seg of path) {
		node = node?.children?.[String(seg)];
		if (!node) return void 0;
	}
	return node;
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Config.js
/**
* Descriptions of configuration values that can be read from a
* `ConfigProvider`. A `Config<T>` explains which keys to read, how to decode
* and validate them, and how to combine defaults, fallbacks, nested paths, and
* multiple settings. Configs are also Effects, so they can be yielded in
* `Effect.gen` after a provider has been supplied.
*
* @stability stable
* @since 4.0.0
*/
const TypeId$6 = "~effect/Config";
/**
* Represents the error type produced when config loading or validation fails.
*
* **When to use**
*
* Use when you need to inspect config loading or validation failures.
*
* **Details**
*
* Wraps either:
* - A `SourceError` — the provider could not read data (I/O failure).
* - A `SchemaError` — the data was found but did not match the schema
*   (wrong type, out of range, missing key, etc.).
*
* @see {@link orElse} – recover from a ConfigError
* @see {@link withDefault} – provide a fallback when relevant input is absent
*
* @stability stable
* @category errors
* @since 4.0.0
*/
var ConfigError = class {
	_tag = "ConfigError";
	name = "ConfigError";
	cause;
	constructor(cause) {
		this.cause = cause;
	}
	get message() {
		return this.cause.toString();
	}
	toString() {
		return `ConfigError(${this.message})`;
	}
};
const Proto$4 = {
	.../*#__PURE__*/ Prototype({
		label: "Config",
		evaluate(fiber) {
			return this.parse(fiber.getRef(ConfigProvider));
		}
	}),
	[TypeId$6]: TypeId$6,
	toJSON() {
		return { _id: "Config" };
	}
};
function make$10(evaluator) {
	const self = Object.create(Proto$4);
	self.evaluator = evaluator;
	self.parse = (provider) => flatMapEager(evaluator(provider, []), fromResult);
	return self;
}
const evaluateAt = (self, provider, pathPrefix) => self.evaluator(provider, pathPrefix);
/**
* Transforms the parsed value of a config with a pure function.
*
* **When to use**
*
* Use when you need to transform a parsed config value with a function that
* cannot fail.
*
* **Example** (Uppercasing a string config)
*
* ```ts import.meta.vitest
* import { Config, ConfigProvider, Effect } from "effect"
*
* const upper = Config.String("name").pipe(
*   Config.map((s) => s.toUpperCase())
* )
*
* const provider = ConfigProvider.fromUnknown({ name: "alice" })
* Effect.runSync(upper.parse(provider)) // => "ALICE"
* ```
*
* @see {@link mapEffect} – when the transformation can fail
*
* @stability stable
* @category mapping
* @since 2.0.0
*/
const map = /*#__PURE__*/ dual(2, (self, f) => {
	return make$10((provider, pathPrefix) => map$3(evaluateAt(self, provider, pathPrefix), map$8(f)));
});
/**
* Provides a fallback value when the config is absent.
*
* **When to use**
*
* Use when you need to make a config key optional with a sensible default.
*
* **Gotchas**
*
* Validation and source errors still propagate. For an {@link all} group, any
* absent child causes the default to replace the entire group unless another
* child fails. Apply defaults to individual children to preserve other values.
*
* A schema that successfully decodes absent input keeps its decoded value
* instead of using the default. Schema configs first represent a missing or
* incompatible provider shape as `undefined`; the default is used only when
* the schema rejects that value and no relevant input was found.
*
* **Example** (Defaulting a missing port)
*
* ```ts import.meta.vitest
* import { Config, ConfigProvider, Effect } from "effect"
*
* const port = Config.Number("port").pipe(Config.withDefault(3000))
*
* const provider = ConfigProvider.fromUnknown({})
* Effect.runSync(port.parse(provider)) // => 3000
* ```
*
* @see {@link option} – returns `Option` instead of a default value
* @see {@link orElse} – catches all errors, not just absent input
*
* @stability stable
* @category combinators
* @since 2.0.0
*/
const withDefault = /*#__PURE__*/ dual(2, (self, defaultValue) => {
	return make$10((provider, pathPrefix) => mapEager(evaluateAt(self, provider, pathPrefix), (resolution) => isFailure$1(resolution) ? succeed$6(defaultValue) : resolution));
});
/**
* Makes a config optional: returns `Some(value)` on success and `None` when the
* config is absent.
*
* **When to use**
*
* Use when you need to handle a config key that may or may not be present.
*
* **Gotchas**
*
* Validation and source errors still propagate. For an {@link all} group, any
* absent child produces `None` unless another child fails. Successful values
* are always wrapped in `Some`, including `undefined` when the schema
* explicitly accepts it. Schema configs first represent a missing or
* incompatible provider shape as `undefined`; `None` is returned only when the
* schema rejects that value and no relevant input was found.
*
* **Example** (Reading optional config)
*
* ```ts import.meta.vitest
* import { Config, ConfigProvider, Effect, Option } from "effect"
*
* const maybePort = Config.option(Config.Number("port"))
*
* const provider = ConfigProvider.fromUnknown({})
* Effect.runSync(maybePort.parse(provider)) // => Option.none()
* ```
*
* @see {@link withDefault} – provide a concrete fallback value instead
*
* @stability stable
* @category combinators
* @since 2.0.0
*/
const option = (self) => self.pipe(map(some), withDefault(none()));
const isSourceError = (u) => isTagged(u, "SourceError");
const cursorToString = () => "<configuration>";
const mapReasons = (f) => (self) => catchCause(self, (cause) => failCause$1(fromReasons(cause.reasons.map(f))));
const loadCursor = (provider, path) => provider.load(path).pipe(mapReasons((reason) => isFailReason(reason) ? makeDieReason(reason.error).annotate(reasonAnnotations(reason)) : reason), mapEager((node) => ({
	provider,
	path,
	node,
	toString: cursorToString
})));
const loadChildCursor = (cursor, segment) => loadCursor(cursor.provider, [...cursor.path, segment]);
const decodeFromCursor = (ast, decode) => decodeTo$1(unknown, ast, new Transformation(transformEffect$1((input) => decode(input)), passthrough$1()));
const isScalarInput = (ast) => {
	switch (ast._tag) {
		case "Union": return ast.types.every(isScalarInput);
		case "Objects":
		case "Arrays":
		case "Suspend": return false;
		default: return true;
	}
};
const hasProviderInput = (ast, node) => {
	switch (ast._tag) {
		case "Objects": return node?._tag === "Record";
		case "Arrays": return node?._tag === "Array";
		case "Union": return ast.types.some((ast) => hasProviderInput(ast, node));
		case "Suspend": return hasProviderInput(ast.thunk(), node);
		default: return node?.value !== void 0;
	}
};
const toConfigCursorAST = /*#__PURE__*/ memoize((root) => {
	const seen = /* @__PURE__ */ new WeakSet();
	const recur = applyToSelfOrLastLinkEncoding((ast) => {
		seen.add(ast);
		switch (ast._tag) {
			case "Objects": {
				const matchesIndex = ast.indexSignatures.map((is) => _is(is.parameter));
				const materialize = fnUntraced(function* (cursor) {
					if (cursor.node?._tag !== "Record") return;
					const node = cursor.node;
					const keys = /* @__PURE__ */ new Set();
					for (const property of ast.propertySignatures) if (typeof property.name === "string") keys.add(property.name);
					if (matchesIndex.length > 0) {
						for (const key of node.keys) if (matchesIndex.some((matches) => matches(key))) keys.add(key);
					}
					const out = {};
					for (const key of keys) {
						const child = yield* loadChildCursor(cursor, key);
						if (child.node !== void 0) assignProperty(out, key, child);
					}
					return out;
				});
				return decodeFromCursor(ast.recur(recur, (ast) => ast), materialize);
			}
			case "Arrays": {
				const materialize = fnUntraced(function* (cursor) {
					if (cursor.node?._tag !== "Array") return;
					const out = [];
					for (let i = 0; i < cursor.node.length; i++) out.push(yield* loadChildCursor(cursor, i));
					return out;
				});
				return decodeFromCursor(ast.recur(recur), materialize);
			}
			case "Union":
				for (const member of ast.types) recur(member);
				if (!isScalarInput(ast)) return ast.recur(recur);
				break;
			case "Suspend": {
				const target = ast.thunk();
				if (!seen.has(target)) recur(target);
				return ast.recur(recur);
			}
			case "Declaration":
			case "Any": throw new globalThis.Error("Config.schema does not support opaque StringTree encodings", { cause: ast });
		}
		return decodeFromCursor(ast, (cursor) => succeed$1(cursor.node?.value));
	});
	return recur(root);
});
/**
* Creates a `Config<T>` from a `Schema.Codec`.
*
* **When to use**
*
* Use when you need to read structured or schema-validated configuration.
*
* **Details**
*
* The optional `path` sets the local path segment(s) for the config lookup.
* It is appended to the logical path prefix accumulated from outer
* {@link nested} calls. Pass a single string for a flat key or an array for
* nested paths.
*
* Convenience constructors such as `String`, `Number`, and `Boolean` delegate
* to this API.
*
* The codec is converted to its canonical `StringTree` form. Its encoded shape
* determines how provider data is loaded: scalar schemas read a co-located
* scalar value, object schemas read declared properties and matching record
* keys, and array schemas read indexed children. A mixed-shape union loads each
* member according to that member's shape before applying the union's mode and
* checks.
*
* At the config's lookup path, a missing node or a node that cannot provide the
* representation required by the schema is decoded as `undefined`. Missing
* object properties remain omitted so the schema's property semantics still
* apply. Decoding success always wins, even when no provider input was found.
* For example,
* `Schema.UndefinedOr(Schema.String)` decodes to `undefined` and is not replaced
* by {@link withDefault}. If decoding fails and no relevant representation was
* found, the config is absent. Invalid data in a relevant representation is a
* validation failure. Provider `SourceError`s are always failures.
*
* **Gotchas**
*
* Plain `Schema.Array` and `Schema.Record` schemas use structural provider
* input. Use {@link Array} or {@link Record} when a flat separated string must
* also be accepted.
*
* `Schema.Struct` and {@link all} describe different lookup models. An
* existing object, even an empty one, is validated as a whole by a struct;
* missing required fields cause a validation failure. An `all` group combines
* independent lookups and is absent if any child is absent and none fail.
*
* The canonical `StringTree` encoding must expose a concrete scalar, object,
* array, or union shape. Opaque encodings such as `Schema.Any`,
* `Schema.Unknown`, `Schema.ObjectKeyword`, `Schema.Json`, and
* `Schema.MutableJson` are rejected synchronously when this config is
* constructed, including when they are nested in another schema. Suspended
* recursive schemas remain supported when their eventual shape is concrete.
* Declarations such as `Schema.URL` also remain supported when their canonical
* encoding has a concrete shape. To read arbitrary JSON from one scalar value,
* use `Schema.fromJsonString(Schema.Json)`.
*
* **Example** (Reading a structured config)
*
* ```ts import.meta.vitest
* import { Config, ConfigProvider, Effect, Schema } from "effect"
*
* const DbConfig = Config.schema(
*   Schema.Struct({
*     host: Schema.String,
*     port: Schema.Int
*   }),
*   "db"
* )
*
* const provider = ConfigProvider.fromUnknown({
*   db: { host: "localhost", port: 5432 }
* })
*
* Effect.runSync(DbConfig.parse(provider)) // => { host: "localhost", port: 5432 }
* ```
*
* @see {@link String} / {@link Number} / {@link Boolean} – shortcuts for
*   single-value configs
*
* @stability stable
* @category schemas
* @since 4.0.0
*/
function schema(codec, path) {
	const codecStringTree = toCodecStringTree(codec);
	const encodedAst = toEncoded(codecStringTree.ast);
	const decodeCursor = decodeUnknownEffect(make$16(toConfigCursorAST(codecStringTree.ast)));
	const localPath = typeof path === "string" ? [path] : path ?? [];
	return make$10((provider, pathPrefix) => {
		const fullPath = [...pathPrefix, ...localPath];
		return loadCursor(provider, fullPath).pipe(flatMapEager((cursor) => decodeCursor(cursor).pipe(mapEager(succeed$6), catchEager((issue) => {
			const error = new ConfigError(new SchemaError(fullPath.length > 0 ? new Pointer(fullPath, issue) : issue));
			return hasProviderInput(encodedAst, cursor.node) ? fail$2(error) : succeed$1(fail$6(error));
		}))), mapReasons((reason) => isDieReason(reason) && isSourceError(reason.defect) ? makeFailReason(new ConfigError(reason.defect)).annotate(reasonAnnotations(reason)) : reason));
	});
}
/**
* Creates a config for a single string value.
*
* **When to use**
*
* Use when reading a single string env var or config key.
*
* **Details**
*
* Shortcut for `Config.schema(Schema.String, name)`.
*
* **Example** (Reading a string config)
*
* ```ts import.meta.vitest
* import { Config, ConfigProvider, Effect } from "effect"
*
* const host = Config.String("HOST")
*
* const provider = ConfigProvider.fromUnknown({ HOST: "localhost" })
* Effect.runSync(host.parse(provider)) // => "localhost"
* ```
*
* @see {@link NonEmptyString} – rejects empty strings
* @see {@link schema} – for more complex types
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
function String$1(name) {
	return schema(String$2, name);
}
/**
* Creates a config for a non-empty string value. Fails if the value is an
* empty string.
*
* **When to use**
*
* Use to read a string config value that must contain at least one character.
*
* **Details**
*
* Shortcut for `Config.schema(Schema.NonEmptyString, name)`.
*
* @see {@link String} for allowing empty strings
*
* @stability stable
* @category constructors
* @since 3.7.0
*/
function NonEmptyString(name) {
	return schema(NonEmptyString$1, name);
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/ulid.js
const maxTimestamp = 2 ** 48 - 1;
const base32Chars = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/** @internal */
const ulidString = (timestampMillis, bytes) => {
	if (bytes.length !== 10) throw new Error(`ULID randomness must be exactly 10 bytes, received ${bytes.length}`);
	const timestamp = Math.min(Math.max(0, Math.trunc(timestampMillis)), maxTimestamp);
	let out = "";
	for (let shift = 45; shift >= 0; shift -= 5) out += base32Chars[Math.floor(timestamp / 2 ** shift) & 31];
	let accumulator = 0;
	let bits = 0;
	for (const byte of bytes) {
		accumulator = accumulator << 8 | byte;
		bits += 8;
		while (bits >= 5) {
			bits -= 5;
			out += base32Chars[accumulator >>> bits & 31];
		}
		accumulator &= (1 << bits) - 1;
	}
	return out;
};
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/internal/uuid.js
const hex = (byte) => byte.toString(16).padStart(2, "0");
/** @internal */
const stringify = (bytes) => {
	return [
		bytes.subarray(0, 4),
		bytes.subarray(4, 6),
		bytes.subarray(6, 8),
		bytes.subarray(8, 10),
		bytes.subarray(10, 16)
	].map((segment) => Array.from(segment, hex).join("")).join("-");
};
const randomBytes$1 = () => globalThis.crypto.getRandomValues(/* @__PURE__ */ new Uint8Array(16));
/** @internal */
function v4Bytes(bytes = randomBytes$1()) {
	bytes[6] = bytes[6] & 15 | 64;
	bytes[8] = bytes[8] & 63 | 128;
	return bytes;
}
const maxV7Timestamp = 2 ** 48 - 1;
/** @internal */
function v7Bytes(timestampMillis, bytes = randomBytes$1()) {
	const timestamp = Math.min(Math.max(0, Math.trunc(timestampMillis)), maxV7Timestamp);
	bytes[0] = Math.floor(timestamp / 2 ** 40);
	bytes[1] = Math.floor(timestamp / 2 ** 32) & 255;
	bytes[2] = Math.floor(timestamp / 2 ** 24) & 255;
	bytes[3] = Math.floor(timestamp / 2 ** 16) & 255;
	bytes[4] = Math.floor(timestamp / 256) & 255;
	bytes[5] = timestamp & 255;
	bytes[6] = bytes[6] & 15 | 112;
	bytes[8] = bytes[8] & 63 | 128;
	return bytes;
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Crypto.js
/**
* Defines a platform-independent service for cryptographic operations.
*
* Runtime packages provide concrete implementations backed by the host
* platform's cryptography APIs. This module defines the service interface and a
* constructor from random-byte and digest primitives. The service provides
* secure random bytes and numbers, UUIDv4 and UUIDv7 generation, shuffling, and
* SHA message digests.
*
* @stability unstable
* @since 4.0.0
*/
const TypeId$5 = "~effect/Crypto";
/**
* Service tag for platform cryptography.
*
* **When to use**
*
* Use when you need to provide or retrieve the full platform cryptography
* service from an effect's context.
*
* **Details**
*
* Providing this service supplies platform-agnostic cryptographic operations
* such as hashing, UUID generation, and secure random values.
*
* @see {@link make} for constructing a Crypto service from primitive operations
*
* @stability unstable
* @category services
* @since 4.0.0
*/
const Crypto = /*#__PURE__*/ Service("effect/Crypto");
/**
* Creates a `Crypto` service from the primitive implementation, deriving the
* random generator helpers and UUID generation from those primitives.
*
* **When to use**
*
* Use to build a Crypto service for a platform integration, test layer, or
* custom runtime from primitive random-byte and digest operations.
*
* **Details**
*
* The constructor derives random numbers, booleans, integer ranges, shuffling,
* and UUID generation from `impl.randomBytes`. Digest operations delegate to
* `impl.digest`.
*
* **Gotchas**
*
* `impl.randomBytes` must return cryptographically secure bytes of the
* requested length. UUID formatting mutates the byte array returned for UUID
* generation, so the implementation should return a fresh array for each call.
*
* **Example** (Creating a Crypto service)
*
* ```ts import.meta.vitest
* import { Crypto, Effect } from "effect"
*
* const testCrypto = Crypto.make({
*   randomBytes: (size) => new Uint8Array(size),
*   digest: (_algorithm, data) => Effect.succeed(data)
* })
*
* await Effect.runPromise(testCrypto.randomBytes(4)) // => new Uint8Array([0, 0, 0, 0])
* ```
*
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const make$9 = (impl) => {
	const randomBytesUnsafe = impl.randomBytes;
	const randomBytes = (size) => map$3(validateSize("randomBytes", size), randomBytesUnsafe);
	const readUint53 = (bytes) => (bytes[0] & 31) * 2 ** 48 + bytes[1] * 2 ** 40 + bytes[2] * 2 ** 32 + bytes[3] * 2 ** 24 + bytes[4] * 2 ** 16 + bytes[5] * 256 + bytes[6];
	const nextDoubleUnsafe = () => readUint53(randomBytesUnsafe(7)) / 2 ** 53;
	const nextIntUnsafe = () => {
		while (true) {
			const bytes = randomBytesUnsafe(7);
			const value = readUint53(bytes);
			if ((bytes[0] & 32) === 0) return value + Number.MIN_SAFE_INTEGER;
			if (value < Number.MAX_SAFE_INTEGER) return value + 1;
		}
	};
	return Crypto.of({
		[TypeId$5]: TypeId$5,
		randomBytes,
		nextDoubleUnsafe,
		nextIntUnsafe,
		digest: impl.digest,
		random: sync(() => nextDoubleUnsafe()),
		randomBoolean: sync(() => nextDoubleUnsafe() > .5),
		randomInt: sync(() => nextIntUnsafe()),
		randomBetween: (min, max) => sync(() => nextBetween(min, max, nextDoubleUnsafe())),
		randomIntBetween(min, max, options) {
			const extra = options?.halfOpen === true ? 0 : 1;
			return sync(() => {
				const minInt = Math.ceil(min);
				const maxInt = Math.floor(max);
				return Math.floor(nextDoubleUnsafe() * (maxInt - minInt + extra)) + minInt;
			});
		},
		randomShuffle: (elements) => sync(() => {
			const buffer = Array.from(elements);
			for (let i = buffer.length - 1; i >= 1; i = i - 1) {
				const index = Math.min(i, Math.floor(nextDoubleUnsafe() * (i + 1)));
				const value = buffer[i];
				buffer[i] = buffer[index];
				buffer[index] = value;
			}
			return buffer;
		}),
		randomUUIDv4: (options) => sync(() => {
			const bytes = v4Bytes(randomBytesUnsafe(16));
			return options?.format === "bytes" ? bytes : stringify(bytes);
		}),
		randomUUIDv7: (options) => clockWith((clock) => {
			const bytes = v7Bytes(clock.currentTimeMillisUnsafe(), randomBytesUnsafe(16));
			return succeed$1(options?.format === "bytes" ? bytes : stringify(bytes));
		}),
		randomULID: clockWith((clock) => succeed$1(ulidString(clock.currentTimeMillisUnsafe(), randomBytesUnsafe(10))))
	});
};
const validateSize = (method, size) => Number.isSafeInteger(size) && size >= 0 ? succeed$1(size) : fail$2(badArgument({
	module: "Crypto",
	method,
	description: "size must be a non-negative safe integer"
}));
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/FiberHandle.js
/**
* Manages at most one fiber inside a scope.
*
* A `FiberHandle<A, E>` can hold one `Fiber<A, E>`. Installing a new fiber
* interrupts the previous one unless the operation is configured with
* `onlyIfMissing`, and closing the owning scope interrupts the current fiber.
* This module includes constructors for handles and scoped runtimes, helpers
* for setting, reading, clearing, and running fibers, and operations for joining
* the current fiber or waiting until the handle is empty.
*
* @stability stable
* @since 2.0.0
*/
const TypeId$4 = "~effect/FiberHandle";
/**
* Returns `true` if a value is a `FiberHandle` by checking for the
* `FiberHandle` runtime marker.
*
* **Example** (Checking fiber handles)
*
* ```ts import.meta.vitest
* import { Effect, FiberHandle } from "effect"
*
* const program = Effect.gen(function*() {
*   const handle = yield* FiberHandle.make()
*
*   return [FiberHandle.isFiberHandle(handle), FiberHandle.isFiberHandle("not a handle")]
* })
*
* const actual = await Effect.runPromise(Effect.scoped(program))
* actual // => [true, false]
* ```
*
* @stability stable
* @category guards
* @since 2.0.0
*/
const isFiberHandle = (u) => hasProperty(u, TypeId$4);
const Proto$3 = {
	[TypeId$4]: TypeId$4,
	...PipeInspectableProto,
	toJSON() {
		return {
			_id: "FiberHandle",
			state: this.state
		};
	}
};
const makeUnsafe$3 = () => {
	const self = Object.create(Proto$3);
	self.state = {
		_tag: "Open",
		fiber: void 0
	};
	self.deferred = makeUnsafe$8();
	return self;
};
/**
* Creates a scoped `FiberHandle` that can store a single fiber.
*
* **Details**
*
* When the associated `Scope` is closed, the contained fiber will be
* interrupted. You can add a fiber to the handle using `FiberHandle.run`, and
* the fiber will be automatically removed from the `FiberHandle` when it
* completes.
*
* **Example** (Creating a scoped fiber handle)
*
* ```ts import.meta.vitest
* import { Effect, FiberHandle } from "effect"
*
* const program = Effect.gen(function*() {
*   const handle = yield* FiberHandle.make()
*
*   // run some effects
*   yield* FiberHandle.run(handle, Effect.never)
*   // this will interrupt the previous fiber
*   yield* FiberHandle.run(handle, Effect.never)
*
*   yield* Effect.yieldNow
*   return handle.state._tag === "Open" && handle.state.fiber !== undefined
* }).pipe(
*   Effect.scoped // The fiber will be interrupted when the scope is closed
* )
*
* const actual = await Effect.runPromise(program)
* actual // => true
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const make$8 = () => acquireRelease(sync(() => makeUnsafe$3()), (handle) => {
	const state = handle.state;
	if (state._tag === "Closed") return void_;
	handle.state = { _tag: "Closed" };
	return state.fiber ? into(asVoid(interruptAs(state.fiber, internalFiberId$2)), handle.deferred) : done(handle.deferred, void_$1);
});
const internalFiberId$2 = -1;
const isInternalInterruption$2 = /*#__PURE__*/ toPredicate(/*#__PURE__*/ compose(filterInterruptors, /*#__PURE__*/ has$3(internalFiberId$2)));
/**
* Sets the fiber in a FiberHandle. When the fiber completes, it will be removed from the FiberHandle.
* If a fiber is already running, it will be interrupted unless `options.onlyIfMissing` is set.
*
* **When to use**
*
* Use when an existing forked fiber must be installed synchronously into a
* handle and immediate interruption of replaced or closed fibers is acceptable.
*
* **Example** (Setting a fiber unsafely)
*
* ```ts import.meta.vitest
* import { Effect, Fiber, FiberHandle } from "effect"
*
* const program = Effect.gen(function*() {
*   const handle = yield* FiberHandle.make()
*   const fiber = Effect.runFork(Effect.succeed("hello"))
*
*   // Set the fiber directly (unsafe)
*   FiberHandle.setUnsafe(handle, fiber)
*
*   // The fiber is now managed by the handle
*   return yield* Fiber.join(fiber)
* })
*
* const actual = await Effect.runPromise(Effect.scoped(program))
* actual // => "hello"
* ```
*
* @stability stable
* @category combinators
* @since 4.0.0
*/
const setUnsafe$1 = /*#__PURE__*/ dual((args) => isFiberHandle(args[0]), (self, fiber, options) => {
	if (self.state._tag === "Closed") {
		fiber.interruptUnsafe(internalFiberId$2);
		return;
	}
	const previous = self.state.fiber;
	if (previous !== void 0) {
		if (previous === fiber) return;
		else if (options?.onlyIfMissing === true) {
			fiber.interruptUnsafe(internalFiberId$2);
			return;
		}
	}
	self.state.fiber = fiber;
	previous?.interruptUnsafe(internalFiberId$2);
	fiber.addObserver((exit) => {
		if (self.state._tag === "Open" && fiber === self.state.fiber) self.state.fiber = void 0;
		if (isFailure(exit) && (options?.propagateInterruption === true ? !isInternalInterruption$2(exit.cause) : !hasInterruptsOnly(exit.cause))) doneUnsafe(self.deferred, exit);
	});
});
/**
* Interrupts the fiber currently stored in the `FiberHandle`, if any, and
* leaves the handle empty.
*
* **Example** (Clearing a fiber handle)
*
* ```ts import.meta.vitest
* import { Effect, FiberHandle, Option } from "effect"
*
* const program = Effect.gen(function*() {
*   const handle = yield* FiberHandle.make()
*
*   // Add a fiber
*   yield* FiberHandle.run(handle, Effect.never)
*
*   // Clear the handle, interrupting the fiber
*   yield* FiberHandle.clear(handle)
*
*   // The handle is now empty
*   return FiberHandle.getUnsafe(handle)
* })
*
* const actual = await Effect.runPromise(Effect.scoped(program))
* actual // => Option.none()
* ```
*
* @stability stable
* @category combinators
* @since 2.0.0
*/
const clear$1 = (self) => uninterruptibleMask((restore) => {
	if (self.state._tag === "Closed" || self.state.fiber === void 0) return void_;
	const fiber = self.state.fiber;
	return andThen(restore(interruptAs(fiber, internalFiberId$2)), sync(() => {
		if (self.state._tag === "Open" && self.state.fiber === fiber) self.state.fiber = void 0;
	}));
});
const constInterruptedFiber$2 = /*#__PURE__*/ function() {
	let fiber = void 0;
	return () => {
		if (fiber === void 0) fiber = runFork(interrupt);
		return fiber;
	};
}();
/**
* Forks an Effect and stores the resulting fiber in the `FiberHandle`.
*
* **Details**
*
* The handle manages only one fiber: running a new effect interrupts the
* previous fiber unless `onlyIfMissing` is set. When the managed fiber
* completes, it is removed from the handle.
* Set `startImmediately: false` to defer startup. By default, the effect starts
* immediately.
*
* **Example** (Running an effect in a fiber handle)
*
* ```ts import.meta.vitest
* import { Effect, Fiber, FiberHandle } from "effect"
*
* const program = Effect.gen(function*() {
*   const handle = yield* FiberHandle.make()
*
*   // Run an effect and get the fiber
*   const fiber = yield* FiberHandle.run(handle, Effect.succeed("hello"))
*   const result = yield* Fiber.join(fiber)
*
*   // Running another effect will interrupt the previous one
*   const fiber2 = yield* FiberHandle.run(handle, Effect.succeed("world"))
*   const result2 = yield* Fiber.join(fiber2)
*   return [result, result2]
* })
*
* const actual = await Effect.runPromise(Effect.scoped(program))
* actual // => ["hello", "world"]
* ```
*
* @stability stable
* @category combinators
* @since 2.0.0
*/
const run$2 = function() {
	const self = arguments[0];
	if (isEffect(arguments[1])) return runImpl$2(self, arguments[1], arguments[2]);
	const options = arguments[1];
	return (effect) => runImpl$2(self, effect, options);
};
const runImpl$2 = (self, effect, options) => withFiber((parent) => {
	if (self.state._tag === "Closed") return interrupt;
	else if (self.state.fiber !== void 0 && options?.onlyIfMissing === true) return sync(constInterruptedFiber$2);
	const fiber = forkUnsafe$1(parent, effect, options?.startImmediately ?? true, true);
	setUnsafe$1(self, fiber, options);
	return succeed$1(fiber);
});
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/FiberMap.js
/**
* Manages fibers by key inside a scope.
*
* A `FiberMap<K, A, E>` owns a map of running fibers, interrupts them when its
* scope closes, and automatically removes each entry when the corresponding
* fiber completes. Use it when a program needs to start, replace, join, or
* interrupt background work by a stable key while keeping all fibers tied to
* one scope.
*
* @stability stable
* @since 2.0.0
*/
const TypeId$3 = "~effect/FiberMap";
/**
* Returns `true` if a value is a `FiberMap`.
*
* **Details**
*
* This is a type guard that checks for the `FiberMap` runtime marker.
*
* **Example** (Checking if a value is a FiberMap)
*
* ```ts import.meta.vitest
* import { Effect, FiberMap } from "effect"
*
* const program = Effect.gen(function*() {
*   const map = yield* FiberMap.make<string>()
*
*   return [FiberMap.isFiberMap(map), FiberMap.isFiberMap({}), FiberMap.isFiberMap(null)]
* })
*
* const actual = await Effect.runPromise(Effect.scoped(program))
* actual // => [true, false, false]
* ```
*
* @stability stable
* @category guards
* @since 2.0.0
*/
const isFiberMap = (u) => hasProperty(u, TypeId$3);
const Proto$2 = {
	[TypeId$3]: TypeId$3,
	[Symbol.iterator]() {
		if (this.state._tag === "Closed") return empty$7();
		return this.state.backing[Symbol.iterator]();
	},
	...PipeInspectableProto,
	toJSON() {
		return {
			_id: "FiberMap",
			state: this.state
		};
	}
};
const makeUnsafe$2 = (backing, deferred) => {
	const self = Object.create(Proto$2);
	self.state = {
		_tag: "Open",
		backing
	};
	self.deferred = deferred;
	return self;
};
/**
* Creates a scoped `FiberMap` for storing fibers by key.
*
* **Details**
*
* When the associated Scope is closed, all fibers in the map will be
* interrupted. You can add fibers to the map using `FiberMap.set` or
* `FiberMap.run`, and the fibers will be automatically removed from the
* `FiberMap` when they complete.
*
* **Example** (Creating a scoped FiberMap)
*
* ```ts import.meta.vitest
* import { Effect, FiberMap } from "effect"
*
* const program = Effect.gen(function*() {
*   const map = yield* FiberMap.make<string>()
*
*   // run some effects and add the fibers to the map
*   yield* FiberMap.run(map, "fiber a", Effect.never)
*   yield* FiberMap.run(map, "fiber b", Effect.never)
*
*   yield* Effect.yieldNow
*   return yield* FiberMap.size(map)
* }).pipe(
*   Effect.scoped // The fibers will be interrupted when the scope is closed
* )
*
* const actual = await Effect.runPromise(program)
* actual // => 2
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const make$7 = () => acquireRelease(sync(() => makeUnsafe$2(empty$2(), makeUnsafe$8())), (map) => suspend$2(() => {
	const state = map.state;
	if (state._tag === "Closed") return void_;
	map.state = { _tag: "Closed" };
	return interruptAll(values(state.backing)).pipe(into(map.deferred));
}));
const internalFiberId$1 = -1;
const isInternalInterruption$1 = /*#__PURE__*/ toPredicate(/*#__PURE__*/ compose(filterInterruptors, /*#__PURE__*/ has$3(internalFiberId$1)));
/**
* Adds a fiber to the `FiberMap` under a key using a synchronous, unsafe
* mutation.
*
* **When to use**
*
* Use when an existing forked fiber must be installed under a key immediately
* and synchronous interruption of the replaced fiber is acceptable.
*
* **Details**
*
* When the fiber completes, it is removed from the map. If the key already has
* a fiber, that previous fiber is interrupted unless `onlyIfMissing` is set;
* in that case a different new fiber is interrupted and the existing entry is
* kept, while re-registering the existing fiber is a no-op.
*
* **Example** (Adding a fiber unsafely)
*
* ```ts import.meta.vitest
* import { Deferred, Effect, Fiber, FiberMap } from "effect"
*
* const program = Effect.gen(function*() {
*   const map = yield* FiberMap.make<string>()
*   const deferred = yield* Deferred.make<string>()
*
*   // Create a fiber and add it to the map
*   const fiber = yield* Effect.forkChild(Deferred.await(deferred))
*   FiberMap.setUnsafe(map, "greeting", fiber)
*
*   yield* Deferred.succeed(deferred, "Hello")
*
*   // Join the fiber to get its successful value
*   return yield* Fiber.join(fiber)
* })
*
* const actual = await Effect.runPromise(Effect.scoped(program))
* actual // => "Hello"
* ```
*
* @stability stable
* @category combinators
* @since 4.0.0
*/
const setUnsafe = /*#__PURE__*/ dual((args) => isFiberMap(args[0]), (self, key, fiber, options) => {
	if (self.state._tag === "Closed") {
		fiber.interruptUnsafe(internalFiberId$1);
		return;
	}
	const previous = get$1(self.state.backing, key);
	if (previous._tag === "Some") {
		if (previous.value === fiber) return;
		else if (options?.onlyIfMissing === true) {
			fiber.interruptUnsafe(internalFiberId$1);
			return;
		}
	}
	set$2(self.state.backing, key, fiber);
	if (previous._tag === "Some") previous.value.interruptUnsafe(internalFiberId$1);
	fiber.addObserver((exit) => {
		if (self.state._tag === "Closed") return;
		const current = get$1(self.state.backing, key);
		if (isSome(current) && fiber === current.value) remove$2(self.state.backing, key);
		if (isFailure(exit) && (options?.propagateInterruption === true ? !isInternalInterruption$1(exit.cause) : !hasInterruptsOnly(exit.cause))) doneUnsafe(self.deferred, exit);
	});
});
/**
* Checks whether a key exists in the FiberMap.
*
* **Example** (Checking if a key exists unsafely)
*
* ```ts import.meta.vitest
* import { Effect, FiberMap } from "effect"
*
* const program = Effect.gen(function*() {
*   const map = yield* FiberMap.make<string>()
*
*   // Add a fiber to the map
*   yield* FiberMap.run(map, "task1", Effect.never)
*
*   // Check if keys exist
*   return [FiberMap.hasUnsafe(map, "task1"), FiberMap.hasUnsafe(map, "task2")]
* })
*
* const actual = await Effect.runPromise(Effect.scoped(program))
* actual // => [true, false]
* ```
*
* @stability stable
* @category combinators
* @since 4.0.0
*/
const hasUnsafe = /*#__PURE__*/ dual(2, (self, key) => self.state._tag === "Closed" ? false : has(self.state.backing, key));
/**
* Removes a fiber from the FiberMap, interrupting it if it exists.
*
* **Example** (Removing a fiber)
*
* ```ts import.meta.vitest
* import { Effect, FiberMap } from "effect"
*
* const program = Effect.gen(function*() {
*   const map = yield* FiberMap.make<string>()
*
*   // Add some fibers to the map
*   yield* FiberMap.run(map, "task1", Effect.never)
*   yield* FiberMap.run(map, "task2", Effect.never)
*
*   const sizeBefore = yield* FiberMap.size(map)
*
*   // Remove a specific fiber (this will interrupt it)
*   yield* FiberMap.remove(map, "task1")
*
*   return [sizeBefore, yield* FiberMap.size(map)]
* })
*
* const actual = await Effect.runPromise(Effect.scoped(program))
* actual // => [2, 1]
* ```
*
* @stability stable
* @category combinators
* @since 2.0.0
*/
const remove$1 = /*#__PURE__*/ dual(2, (self, key) => suspend$2(() => {
	if (self.state._tag === "Closed") return void_;
	const fiber = get$1(self.state.backing, key);
	if (fiber._tag === "None") return void_;
	return interruptAs(fiber.value, internalFiberId$1);
}));
/**
* Removes all fibers from the FiberMap, interrupting them.
*
* **Example** (Clearing all fibers)
*
* ```ts import.meta.vitest
* import { Effect, FiberMap } from "effect"
*
* const program = Effect.gen(function*() {
*   const map = yield* FiberMap.make<string>()
*
*   // Add some fibers to the map
*   yield* FiberMap.run(map, "task1", Effect.never)
*   yield* FiberMap.run(map, "task2", Effect.never)
*   yield* FiberMap.run(map, "task3", Effect.never)
*
*   const sizeBefore = yield* FiberMap.size(map)
*
*   // Clear all fibers (this will interrupt all of them)
*   yield* FiberMap.clear(map)
*
*   return [sizeBefore, yield* FiberMap.size(map)]
* })
*
* const actual = await Effect.runPromise(Effect.scoped(program))
* actual // => [3, 0]
* ```
*
* @stability stable
* @category combinators
* @since 2.0.0
*/
const clear = (self) => suspend$2(() => {
	if (self.state._tag === "Closed") return void_;
	return interruptAllAs(values(self.state.backing), internalFiberId$1);
});
const constInterruptedFiber$1 = /*#__PURE__*/ function() {
	let fiber = void 0;
	return () => {
		if (fiber === void 0) fiber = runFork(interrupt);
		return fiber;
	};
}();
/**
* Forks an Effect and stores the resulting fiber in the `FiberMap` under a key.
*
* **Details**
*
* When the fiber completes, it is removed from the map. If the key already has
* a fiber, the previous fiber is interrupted unless `onlyIfMissing` is set.
* Set `startImmediately: false` to defer startup. By default, the effect starts
* immediately.
*
* **Example** (Forking effects into a map)
*
* ```ts import.meta.vitest
* import { Effect, Fiber, FiberMap } from "effect"
*
* const program = Effect.gen(function*() {
*   const map = yield* FiberMap.make<string>()
*
*   // Run effects and add the fibers to the map
*   const fiber1 = yield* FiberMap.run(map, "task1", Effect.succeed("Hello"))
*   const fiber2 = yield* FiberMap.run(map, "task2", Effect.succeed("World"))
*
*   // Join the fibers to get their successful values
*   const result1 = yield* Fiber.join(fiber1)
*   const result2 = yield* Fiber.join(fiber2)
*   return [result1, result2, yield* FiberMap.size(map)]
* })
*
* const actual = await Effect.runPromise(Effect.scoped(program))
* actual // => ["Hello", "World", 0]
* ```
*
* @stability stable
* @category combinators
* @since 2.0.0
*/
const run$1 = function() {
	const self = arguments[0];
	if (isEffect(arguments[2])) return runImpl$1(self, arguments[1], arguments[2], arguments[3]);
	const key = arguments[1];
	const options = arguments[2];
	return (effect) => runImpl$1(self, key, effect, options);
};
const runImpl$1 = (self, key, effect, options) => withFiber((parent) => {
	if (self.state._tag === "Closed") return interrupt;
	else if (options?.onlyIfMissing === true && hasUnsafe(self, key)) return sync(constInterruptedFiber$1);
	const fiber = forkUnsafe$1(parent, effect, options?.startImmediately ?? true, true);
	setUnsafe(self, key, fiber, options);
	return succeed$1(fiber);
});
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/FiberSet.js
/**
* Manages many fibers together inside one scope.
*
* A `FiberSet<A, E>` tracks running fibers, removes each fiber when it
* completes, and interrupts all still-running fibers when the owning scope
* closes. This module includes scoped runtime constructors plus helpers for
* adding, clearing, running, counting, joining, and waiting for managed fibers.
*
* @stability stable
* @since 2.0.0
*/
const TypeId$2 = "~effect/FiberSet";
/**
* Checks whether a value is a FiberSet.
*
* **Example** (Checking if a value is a FiberSet)
*
* ```ts import.meta.vitest
* import { Effect, FiberSet } from "effect"
*
* const program = Effect.gen(function*() {
*   const set = yield* FiberSet.make()
*
*   return [FiberSet.isFiberSet(set), FiberSet.isFiberSet({})]
* })
*
* const actual = await Effect.runPromise(Effect.scoped(program))
* actual // => [true, false]
* ```
*
* @stability stable
* @category guards
* @since 2.0.0
*/
const isFiberSet = (u) => hasProperty(u, TypeId$2);
const Proto$1 = {
	[TypeId$2]: TypeId$2,
	[Symbol.iterator]() {
		if (this.state._tag === "Closed") return empty$7();
		return this.state.backing[Symbol.iterator]();
	},
	...PipeInspectableProto,
	toJSON() {
		return {
			_id: "FiberSet",
			state: this.state
		};
	}
};
const makeUnsafe$1 = (backing, deferred) => {
	const self = Object.create(Proto$1);
	self.state = {
		_tag: "Open",
		backing
	};
	self.deferred = deferred;
	return self;
};
/**
* Creates a scoped `FiberSet` for storing fibers.
*
* **Details**
*
* When the associated Scope is closed, all fibers in the set will be
* interrupted. You can add fibers to the set using `FiberSet.add` or
* `FiberSet.run`, and the fibers will be automatically removed from the
* FiberSet when they complete.
*
* **Example** (Creating a scoped FiberSet)
*
* ```ts import.meta.vitest
* import { Effect, FiberSet } from "effect"
*
* const program = Effect.gen(function*() {
*   const set = yield* FiberSet.make()
*
*   // run some effects and add the fibers to the set
*   yield* FiberSet.run(set, Effect.never)
*   yield* FiberSet.run(set, Effect.never)
*
*   yield* Effect.yieldNow
*   return yield* FiberSet.size(set)
* }).pipe(
*   Effect.scoped // The fibers will be interrupted when the scope is closed
* )
*
* const actual = await Effect.runPromise(program)
* actual // => 2
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const make$6 = () => acquireRelease(sync(() => makeUnsafe$1(/* @__PURE__ */ new Set(), makeUnsafe$8())), (set) => suspend$2(() => {
	const state = set.state;
	if (state._tag === "Closed") return void_;
	set.state = { _tag: "Closed" };
	const fibers = state.backing;
	return interruptAll(fibers).pipe(into(set.deferred));
}));
const internalFiberId = -1;
const isInternalInterruption = /*#__PURE__*/ toPredicate(/*#__PURE__*/ compose(filterInterruptors, /*#__PURE__*/ has$3(internalFiberId)));
/**
* Adds an existing fiber to the `FiberSet` using a synchronous, unsafe
* mutation.
*
* **When to use**
*
* Use when an already forked fiber must be registered immediately and
* synchronous interruption on a closed set is acceptable.
*
* **Details**
*
* When the fiber completes, it is removed from the set. If the set is already
* closed, the supplied fiber is interrupted immediately. Non-interruption
* failures are recorded for `FiberSet.join`.
*
* **Example** (Adding a fiber unsafely)
*
* ```ts import.meta.vitest
* import { Effect, FiberSet } from "effect"
*
* const program = Effect.gen(function*() {
*   const set = yield* FiberSet.make()
*   const fiber = yield* Effect.forkChild(Effect.never)
*
*   // Unsafe add - doesn't return an Effect
*   FiberSet.addUnsafe(set, fiber)
*
*   // The fiber is now managed by the set
*   return yield* FiberSet.size(set)
* })
*
* const actual = await Effect.runPromise(Effect.scoped(program))
* actual // => 1
* ```
*
* @stability stable
* @category combinators
* @since 4.0.0
*/
const addUnsafe = /*#__PURE__*/ dual((args) => isFiberSet(args[0]), (self, fiber, options) => {
	if (self.state._tag === "Closed") {
		fiber.interruptUnsafe(internalFiberId);
		return;
	} else if (self.state.backing.has(fiber)) return;
	self.state.backing.add(fiber);
	fiber.addObserver((exit) => {
		if (self.state._tag === "Closed") return;
		self.state.backing.delete(fiber);
		if (isFailure(exit) && (options?.propagateInterruption === true ? !isInternalInterruption(exit.cause) : !hasInterruptsOnly(exit.cause))) doneUnsafe(self.deferred, exit);
	});
});
const constInterruptedFiber = /*#__PURE__*/ function() {
	let fiber = void 0;
	return () => {
		if (fiber === void 0) fiber = runFork(interrupt);
		return fiber;
	};
}();
/**
* Forks an Effect and adds the fiber to the FiberSet. The fiber is removed
* when it completes. Set `startImmediately: false` to defer startup. By default,
* the effect starts immediately.
*
* **Example** (Forking effects into a set)
*
* ```ts import.meta.vitest
* import { Effect, Fiber, FiberSet } from "effect"
*
* const program = Effect.gen(function*() {
*   const set = yield* FiberSet.make()
*
*   // Fork and add to set
*   const fiber1 = yield* FiberSet.run(set, Effect.succeed("hello"))
*   const fiber2 = yield* FiberSet.run(set, Effect.succeed("world"))
*
*   // Get results
*   return [yield* Fiber.join(fiber1), yield* Fiber.join(fiber2)]
* })
*
* const actual = await Effect.runPromise(Effect.scoped(program))
* actual // => ["hello", "world"]
* ```
*
* @stability stable
* @category combinators
* @since 2.0.0
*/
const run = function() {
	const self = arguments[0];
	if (!isEffect(arguments[1])) {
		const options = arguments[1];
		return (effect) => runImpl(self, effect, options);
	}
	return runImpl(self, arguments[1], arguments[2]);
};
const runImpl = (self, effect, options) => withFiber((parent) => {
	if (self.state._tag === "Closed") return sync(constInterruptedFiber);
	const fiber = forkUnsafe$1(parent, effect, options?.startImmediately ?? true, true);
	addUnsafe(self, fiber, options);
	return succeed$1(fiber);
});
/**
* Waits until the fiber set is empty.
*
* **Example** (Waiting for an empty set)
*
* ```ts import.meta.vitest
* import { Effect, FiberSet } from "effect"
*
* const program = Effect.gen(function*() {
*   const set = yield* FiberSet.make()
*
*   yield* FiberSet.run(set, Effect.yieldNow)
*   yield* FiberSet.run(set, Effect.yieldNow)
*
*   // Wait for all fibers to complete
*   yield* FiberSet.awaitEmpty(set)
*
*   return yield* FiberSet.size(set)
* })
*
* const actual = await Effect.runPromise(Effect.scoped(program))
* actual // => 0
* ```
*
* @stability stable
* @category combinators
* @since 3.13.0
*/
const awaitEmpty = (self) => whileLoop({
	while: () => self.state._tag === "Open" && self.state.backing.size > 0,
	body: () => await_(headUnsafe(self)),
	step: constVoid
});
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Logger.js
/**
* Context reference containing the active loggers for the current fiber.
*
* **Details**
*
* By default this set includes the default logger and the tracer logger.
* Providing `Logger.layer` replaces or merges with this set depending on its
* options.
*
* **Example** (Accessing current loggers)
*
* ```ts import.meta.vitest
* import { Effect, Logger } from "effect"
*
* const messages: Array<unknown> = []
* const customLogger = Logger.make((options) => {
*   messages.push(options.message)
* })
* const program = Effect.gen(function*() {
*   const currentLoggers = yield* Effect.service(Logger.CurrentLoggers)
*   yield* Effect.log("Hello from custom logger").pipe(
*     Effect.provide(Logger.layer([customLogger]))
*   )
*   return currentLoggers.has(Logger.defaultLogger)
* })
*
* Effect.runSync(program) // => true
* messages // => [["Hello from custom logger"]]
* ```
*
* @stability stable
* @category services
* @since 4.0.0
*/
const CurrentLoggers = CurrentLoggers$1;
/**
* A `Logger` which includes log messages as tracer span events.
*
* **Details**
*
* This logger integrates logging with distributed tracing by recording
* all log messages as events on the current trace span, making them visible
* in tracing tools like OpenTelemetry, Jaeger, or Zipkin.
*
* This logger is included in the default set of loggers for all Effect programs,
* so log messages automatically appear as span events unless you override the
* default loggers.
*
* **Example** (Recording logs as trace span events)
*
* ```ts import.meta.vitest
* import { Effect, Logger } from "effect"
*
* const program = Effect.log("span event").pipe(
*   Effect.withSpan("operation"),
*   Effect.provide(Logger.layer([Logger.tracerLogger]))
* )
* Effect.runSync(program)
* ```
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const tracerLogger = tracerLogger$1;
/**
* Creates a `Layer` which will overwrite the current set of loggers with the
* specified array of `loggers`.
*
* **Details**
*
* If the specified array of `loggers` should be _merged_ with the current set
* of loggers (instead of overwriting them), set `mergeWithExisting` to `true`.
*
* **Example** (Providing logger layers)
*
* ```ts import.meta.vitest
* import { Effect, Logger } from "effect"
*
* const messages: Array<unknown> = []
* const customLogger = Logger.make((options) => {
*   messages.push(options.message)
* })
* const CustomLoggerLayer = Logger.layer([customLogger])
*
* const program = Effect.log("Application started").pipe(
*   Effect.provide(CustomLoggerLayer)
* )
* Effect.runSync(program)
* messages // => [["Application started"]]
* ```
*
* @stability stable
* @category layers
* @since 4.0.0
*/
const layer$4 = (loggers, options) => effect(CurrentLoggers, withFiber$1(fnUntraced$1(function* (fiber) {
	const currentLoggers = new Set(options?.mergeWithExisting === true ? fiber.getRef(CurrentLoggers$1) : []);
	for (const logger of loggers) currentLoggers.add(isEffect$1(logger) ? yield* logger : logger);
	return currentLoggers;
})));
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/ManagedRuntime.js
const TypeId$1 = "~effect/ManagedRuntime";
/**
* Creates a `ManagedRuntime` from a layer.
*
* **When to use**
*
* Use to create a reusable runtime from a `Layer` for application entry points
* or integration code that runs many effects without rebuilding services.
*
* **Details**
*
* The layer is built lazily on first use and its context is cached for
* subsequent runs. Resources acquired by the layer are owned by the runtime and
* are released when `dispose` or `disposeEffect` is run. `options.memoMap` can
* be used to share layer memoization with other layer builds.
*
* **Gotchas**
*
* Dispose the runtime when it is no longer needed. A runtime cannot be reused
* after disposal.
*
* **Example** (Creating a managed runtime)
*
* ```ts import.meta.vitest
* import { Context, Effect, Layer, ManagedRuntime } from "effect"
*
* const notifications: Array<string> = []
*
* class Notifications extends Context.Service<Notifications, {
*   readonly notify: (message: string) => Effect.Effect<void>
* }>()("Notifications") {
*   static readonly layer = Layer.succeed(this)({
*     notify: Effect.fn("Notifications.notify")((message) =>
*       Effect.sync(() => notifications.push(message))
*     )
*   })
* }
*
* const runtime = ManagedRuntime.make(Notifications.layer)
*
* const program = Effect.flatMap(
*   Notifications,
*   (_) => _.notify("Hello, world!")
* ).pipe(Effect.ensuring(runtime.disposeEffect))
*
* await runtime.runPromise(program)
* notifications // => ["Hello, world!"]
* ```
*
* @see {@link ManagedRuntime} for the returned runtime interface
* @see {@link Layer.MemoMap} for shared layer memoization
* @see {@link Layer.build} for lower-level scoped layer construction
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const make$5 = (layer, options) => {
	const memoMap = options?.memoMap ?? makeMemoMapUnsafe();
	const scope = makeUnsafe$7("sequential");
	const layerScope = forkUnsafe(scope, "sequential");
	const fiberScope = forkUnsafe(scope, "parallel");
	const defaultRunOptions = { onFiberStart: runIn(fiberScope) };
	const mergeRunOptions = (options) => options ? {
		...options,
		onFiberStart: options.onFiberStart ? (fiber) => {
			defaultRunOptions.onFiberStart(fiber);
			options.onFiberStart(fiber);
		} : defaultRunOptions.onFiberStart
	} : defaultRunOptions;
	let buildFiber;
	const contextEffect = withFiber((fiber) => {
		if (!buildFiber) buildFiber = runFork(tap(buildWithMemoMap(layer, memoMap, layerScope), (context) => sync(() => {
			self.cachedContext = context;
		})), {
			...defaultRunOptions,
			scheduler: fiber.cache.scheduler
		});
		return flatten(await_(buildFiber));
	});
	const self = {
		[TypeId$1]: TypeId$1,
		memoMap,
		scope,
		contextEffect,
		cachedContext: void 0,
		context() {
			return self.cachedContext === void 0 ? runPromise(self.contextEffect) : Promise.resolve(self.cachedContext);
		},
		dispose() {
			return runPromise(self.disposeEffect);
		},
		[Symbol.asyncDispose]() {
			return self.dispose();
		},
		disposeEffect: withFiber((fiber) => {
			for (let current = fiber; current; current = current._parent) scopeRemoveFinalizerUnsafe(fiberScope, current);
			self.contextEffect = die("ManagedRuntime disposed");
			self.cachedContext = void 0;
			return close(self.scope, void_$1);
		}),
		runFork(effect, options) {
			return self.cachedContext === void 0 ? runFork(provide(self, effect), mergeRunOptions(options)) : runForkWith(self.cachedContext)(effect, mergeRunOptions(options));
		},
		runCallback(effect, options) {
			return self.cachedContext === void 0 ? runCallback(provide(self, effect), mergeRunOptions(options)) : runCallbackWith(self.cachedContext)(effect, mergeRunOptions(options));
		},
		runSyncExit(effect) {
			return self.cachedContext === void 0 ? runSyncExit(provide(self, effect)) : runSyncExitWith(self.cachedContext)(effect);
		},
		runSync(effect) {
			return self.cachedContext === void 0 ? runSync$1(provide(self, effect)) : runSyncWith(self.cachedContext)(effect);
		},
		runPromiseExit(effect, options) {
			return self.cachedContext === void 0 ? runPromiseExit(provide(self, effect), mergeRunOptions(options)) : runPromiseExitWith(self.cachedContext)(effect, mergeRunOptions(options));
		},
		runPromise(effect, options) {
			return self.cachedContext === void 0 ? runPromise(provide(self, effect), mergeRunOptions(options)) : runPromiseWith(self.cachedContext)(effect, mergeRunOptions(options));
		}
	};
	return self;
};
function provide(managed, effect) {
	return flatMap(managed.contextEffect, (context) => provideContext(effect, context));
}
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/Ref.js
/**
* Stores fiber-safe mutable state inside Effect programs.
*
* A `Ref<A>` holds one value and exposes reads, writes, and atomic
* transformations as effects, so state changes compose with Effect's
* concurrency model. This module includes constructors, safe and unsafe reads,
* set and get-and-set helpers, update and modify helpers, and conditional
* update variants that leave the value unchanged when an `Option.none` result
* is returned.
*
* @stability stable
* @since 2.0.0
*/
const RefProto = {
	["~effect/Ref"]: { _A: identity },
	...PipeInspectableProto,
	toJSON() {
		return {
			_id: "Ref",
			ref: this.ref
		};
	}
};
/**
* Creates a new Ref with the specified initial value (unsafe version).
*
* **When to use**
*
* Use when you need immediate synchronous construction and can guarantee
* that creating the `Ref` outside of `Effect` is safe.
*
* **Gotchas**
*
* Prefer `Ref.make` for Effect-wrapped creation in Effect programs.
*
* **Example** (Creating a ref unsafely)
*
* ```ts import.meta.vitest
* import { Ref } from "effect"
*
* const counter = Ref.makeUnsafe(0)
* Ref.getUnsafe(counter) // => 0
* ```
*
* @stability stable
* @category constructors
* @since 4.0.0
*/
const makeUnsafe = (value) => {
	const self = Object.create(RefProto);
	self.ref = make$15(value);
	return self;
};
/**
* Creates a new Ref with the specified initial value.
*
* **When to use**
*
* Use to create a `Ref` for shared mutable state inside an Effect program.
*
* **Example** (Creating a ref)
*
* ```ts import.meta.vitest
* import { Effect, Ref } from "effect"
*
* const program = Effect.gen(function*() {
*   const ref = yield* Ref.make(42)
*   return yield* Ref.get(ref)
* })
*
* await Effect.runPromise(program) // => 42
* ```
*
* @see {@link makeUnsafe} for synchronous construction outside Effect code
*
* @stability stable
* @category constructors
* @since 2.0.0
*/
const make$4 = (value) => sync(() => makeUnsafe(value));
/**
* Gets the current value of the Ref.
*
* **When to use**
*
* Use to read the current `Ref` value without changing it.
*
* **Example** (Getting the current value)
*
* ```ts import.meta.vitest
* import { Effect, Ref } from "effect"
*
* const program = Effect.gen(function*() {
*   const ref = yield* Ref.make(42)
*   return yield* Ref.get(ref)
* })
*
* await Effect.runPromise(program) // => 42
* ```
*
* @see {@link set} for replacing the current value
*
* @stability stable
* @category getters
* @since 2.0.0
*/
const get = (self) => sync(() => self.ref.current);
/**
* Sets the value of the Ref to the specified value.
*
* **When to use**
*
* Use to replace the current `Ref` value with a known value.
*
* **Example** (Setting a value)
*
* ```ts import.meta.vitest
* import { Effect, Ref } from "effect"
*
* const program = Effect.gen(function*() {
*   const ref = yield* Ref.make(0)
*   yield* Ref.set(ref, 42)
*   return yield* Ref.get(ref)
* })
*
* const program2 = Effect.gen(function*() {
*   const ref = yield* Ref.make(0)
*   yield* Ref.set(ref, 100)
*   return yield* Ref.get(ref)
* })
*
* await Effect.runPromise(program) // => 42
* await Effect.runPromise(program2) // => 100
* ```
*
* @see {@link getAndSet} for setting while returning the previous value
* @see {@link setAndGet} for setting while returning the new value
*
* @stability stable
* @category mutations
* @since 2.0.0
*/
const set = /*#__PURE__*/ dual(2, (self, value) => sync(() => set$1(self.ref, value)));
/**
* Gets the current value of the Ref, sets it to the specified value, and returns the previous value atomically.
*
* **When to use**
*
* Use to replace a plain `Ref` value while returning the previous value.
*
* **Example** (Replacing a value atomically)
*
* ```ts import.meta.vitest
* import { Effect, Ref } from "effect"
*
* const program = Effect.gen(function*() {
*   const ref = yield* Ref.make("initial")
*
*   const previous = yield* Ref.getAndSet(ref, "updated")
*   const current = yield* Ref.get(ref)
*   return [previous, current]
* })
*
* await Effect.runPromise(program) // => ["initial", "updated"]
* ```
*
* @see {@link set} for setting without returning the previous value
* @see {@link getAndUpdate} for deriving the new value from the previous value
*
* @stability stable
* @category mutations
* @since 2.0.0
*/
const getAndSet = /*#__PURE__*/ dual(2, (self, value) => sync(() => {
	const current = self.ref.current;
	self.ref.current = value;
	return current;
}));
/**
* Modifies the value of the Ref atomically using the given function.
*
* **When to use**
*
* Use to compute both a separate return value and the next stored `Ref` value
* in one atomic update.
*
* **Details**
*
* The function receives the current value and returns a tuple of
* `[result, newValue]`. The Ref is updated with `newValue`, and `result` is
* returned by the effect.
*
* **Example** (Modifying a value atomically)
*
* ```ts import.meta.vitest
* import { Effect, Ref } from "effect"
*
* const program = Effect.gen(function*() {
*   const counter = yield* Ref.make(10)
*
*   const result = yield* Ref.modify(counter, (n) => [
*     `Previous value was ${n}`,
*     n * 2
*   ])
*   const current = yield* Ref.get(counter)
*   return [result, current]
* })
*
* const program2 = Effect.gen(function*() {
*   const state = yield* Ref.make({ count: 0, total: 0 })
*   return yield* Ref.modify(state, (s) => [
*     s.count,
*     { count: s.count + 1, total: s.total + s.count + 1 }
*   ])
* })
*
* await Effect.runPromise(program) // => ["Previous value was 10", 20]
* await Effect.runPromise(program2) // => 0
* ```
*
* @see {@link updateAndGet} for returning the new stored value
* @see {@link modifySome} for optionally updating while returning a separate result
*
* @stability stable
* @category mutations
* @since 2.0.0
*/
const modify = /*#__PURE__*/ dual(2, (self, f) => sync(() => {
	const [b, a] = f(self.ref.current);
	self.ref.current = a;
	return b;
}));
/**
* Updates the value of the Ref atomically using the given function.
*
* **When to use**
*
* Use to apply a `Ref` state transition without returning a value.
*
* **Example** (Updating a value)
*
* ```ts import.meta.vitest
* import { Effect, Ref } from "effect"
*
* const program = Effect.gen(function*() {
*   const counter = yield* Ref.make(5)
*
*   yield* Ref.update(counter, (n) => n * 2)
*   return yield* Ref.get(counter)
* })
*
* const program2 = Effect.gen(function*() {
*   const counter = yield* Ref.make(5)
*   yield* Ref.update(counter, (n: number) => n + 10)
*   return yield* Ref.get(counter)
* })
*
* await Effect.runPromise(program) // => 10
* await Effect.runPromise(program2) // => 15
* ```
*
* @see {@link updateAndGet} for returning the new value
* @see {@link getAndUpdate} for returning the previous value
*
* @stability stable
* @category mutations
* @since 2.0.0
*/
const update = /*#__PURE__*/ dual(2, (self, f) => sync(() => {
	self.ref.current = f(self.ref.current);
}));
/**
* Updates the value of the Ref atomically using the given function and returns the new value.
*
* **When to use**
*
* Use to apply a `Ref` state transition and return the new stored value.
*
* **Example** (Updating and returning the new value)
*
* ```ts import.meta.vitest
* import { Effect, Ref } from "effect"
*
* const program = Effect.gen(function*() {
*   const counter = yield* Ref.make(5)
*
*   const newValue = yield* Ref.updateAndGet(counter, (n) => n * 3)
*   const current = yield* Ref.get(counter)
*   return [newValue, current]
* })
*
* await Effect.runPromise(program) // => [15, 15]
* ```
*
* @see {@link update} for updating without returning the new value
* @see {@link getAndUpdate} for returning the previous value instead
*
* @stability stable
* @category mutations
* @since 2.0.0
*/
const updateAndGet = /*#__PURE__*/ dual(2, (self, f) => sync(() => self.ref.current = f(self.ref.current)));
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/process/ChildProcessSpawner.js
/**
* Service boundary for starting and controlling child processes.
*
* `ChildProcessSpawner` is the service used by `ChildProcess` commands to start
* operating-system processes. A spawner turns a command description into a
* handle that can write to stdin, read stdout and stderr, wait for exit, kill
* the process, and manage whether the process keeps its parent alive. Platform
* backends implement this service, while most application code uses the higher
* level `ChildProcess` module.
*
* @stability unstable
* @since 4.0.0
*/
/**
* Constructs branded child process `ExitCode` values.
*
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const ExitCode = /*#__PURE__*/ nominal();
/**
* Constructs branded child process `ProcessId` values.
*
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const ProcessId = /*#__PURE__*/ nominal();
const HandleTypeId = "~effect/process/ChildProcessSpawner/ChildProcessHandle";
const HandleProto = {
	[HandleTypeId]: HandleTypeId,
	...BaseProto,
	toJSON() {
		return {
			_id: "ChildProcessHandle",
			pid: this.pid
		};
	}
};
/**
* Constructs a new `ChildProcessHandle`.
*
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const makeHandle = (params) => Object.setPrototypeOf({ ...params }, HandleProto);
/**
* Creates a `ChildProcessSpawner` service from a `spawn` function, deriving
* helpers for exit codes and output collection from that implementation.
*
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const make$3 = (spawn) => {
	const streamString = (command, options) => spawn(command).pipe(map$3((handle) => decodeText(options?.includeStderr === true ? handle.all : handle.stdout)), unwrap);
	const streamLines = (command, options) => splitLines(streamString(command, options));
	return ChildProcessSpawner.of({
		spawn,
		exitCode: (command) => scoped(flatMap(spawn(command), (handle) => handle.exitCode)),
		streamString,
		streamLines,
		lines: (command, options) => runCollect(streamLines(command, options)),
		string: (command, options) => mkString(streamString(command, options))
	});
};
/**
* Service tag for child process spawning.
*
* @stability unstable
* @category services
* @since 4.0.0
*/
var ChildProcessSpawner = class extends (/*#__PURE__*/ Service()("effect/process/ChildProcessSpawner")) {};
//#endregion
//#region node_modules/.pnpm/effect@4.0.3/node_modules/effect/dist/process/ChildProcess.js
/**
* Describes child processes before they are started.
*
* A `Command` stores the executable, arguments, environment, standard streams,
* working directory, and other process options. Commands can also be piped
* together. A command is an `Effect`; running it asks the
* `ChildProcessSpawner` service to start the process and returns a
* `ChildProcessHandle`.
*
* @stability unstable
* @since 4.0.0
*/
const TypeId = "~effect/process/ChildProcess";
const Proto = {
	.../*#__PURE__*/ Prototype({
		label: "Command",
		evaluate(fiber) {
			return getUnsafe$1(fiber.context, ChildProcessSpawner).spawn(this);
		}
	}),
	[TypeId]: TypeId
};
const makeStandardCommand = (command, args, options) => Object.assign(Object.create(Proto), {
	_tag: "StandardCommand",
	command,
	args,
	options
});
/**
* Create a command from a template literal, options + template, or array form.
*
* **Details**
*
* This function supports three calling conventions:
* 1. Template literal: `make\`npm run build\``
* 2. Options + template literal: `make({ cwd: "/app" })\`npm run build\``
* 3. Array form: `make("npm", ["run", "build"], options?)`
*
* Template literals are not parsed until execution time, allowing parsing
* errors to flow through Effect's error channel.
*
* **Example** (Creating commands)
*
* ```ts import.meta.vitest
* import { ChildProcess } from "effect/process"
*
* // Template literal form
* const cmd1 = ChildProcess.make`echo "hello"`
*
* // With options
* const cmd2 = ChildProcess.make({ cwd: "/tmp" })`ls -la`
*
* // Array form
* const cmd3 = ChildProcess.make("git", ["status"])
*
* const result = [cmd1.command, cmd2.options.cwd, cmd3.args[0]] // => ["echo", "/tmp", "status"]
* ```
*
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const make$2 = function make(...args) {
	if (isTemplateString(args[0])) {
		const [templates, ...expressions] = args;
		const tokens = parseTemplates(templates, expressions);
		return makeStandardCommand(tokens[0] ?? "", tokens.slice(1), {});
	}
	if (typeof args[0] === "object" && !Array.isArray(args[0]) && !isTemplateString(args[0])) {
		const options = args[0];
		return function(templates, ...expressions) {
			const tokens = parseTemplates(templates, expressions);
			return makeStandardCommand(tokens[0] ?? "", tokens.slice(1), options);
		};
	}
	if (typeof args[0] === "string" && !Array.isArray(args[1])) {
		const [command, options = {}] = args;
		return makeStandardCommand(command, [], options);
	}
	const [command, cmdArgs = [], options = {}] = args;
	return makeStandardCommand(command, cmdArgs, options);
};
const isTemplateString = (u) => Array.isArray(u) && "raw" in u && Array.isArray(u.raw);
/**
* Parses an fd name like "fd3" to its numeric index.
* Returns undefined if the name is invalid.
*
* @stability unstable
* @category converting
* @since 4.0.0
*/
const parseFdName = (name) => {
	const match = /^fd(\d+)$/.exec(name);
	if (match === null) return void 0;
	const fd = parseInt(match[1], 10);
	return fd >= 3 ? fd : void 0;
};
/**
* Create an fd name from its numeric index.
*
* @stability unstable
* @category converting
* @since 4.0.0
*/
const fdName = (fd) => `fd${fd}`;
const parseTemplates = (templates, expressions) => {
	let tokens = [];
	for (const [index, template] of templates.entries()) tokens = parseTemplate(templates, expressions, tokens, template, index);
	return tokens;
};
const parseTemplate = (templates, expressions, prevTokens, template, index) => {
	const rawTemplate = templates.raw[index];
	if (rawTemplate === void 0) throw new Error(`Invalid backslash sequence: ${templates.raw[index]}`);
	const { hasLeadingWhitespace, hasTrailingWhitespace, tokens } = splitByWhitespaces(template, rawTemplate);
	const nextTokens = concatTokens(prevTokens, tokens, hasLeadingWhitespace);
	if (index === expressions.length) return nextTokens;
	const expression = expressions[index];
	const expressionTokens = Array.isArray(expression) ? expression.map((expression) => parseExpression(expression)) : [parseExpression(expression)];
	return concatTokens(nextTokens, expressionTokens, hasTrailingWhitespace);
};
/**
* Convert valid expressions defined in a template string command (i.e. using
* `${expression}` into strings.
*/
const parseExpression = (expression) => {
	if (typeof expression === "string") return expression;
	return String(expression);
};
const DELIMITERS = /*#__PURE__*/ new Set([
	" ",
	"	",
	"\r",
	"\n"
]);
/**
* Number of characters in backslash escape sequences: \0 \xXX or \uXXXX
* \cX is allowed in RegExps but not in strings
* Octal sequences are not allowed in strict mode
*/
const ESCAPE_LENGTH = {
	x: 3,
	u: 5
};
/**
* Splits a template string by whitespace while also properly handling escape
* sequences.
*
* As an example, let's review the following valid commands:
*
* ```ts
* ChildProcess.exec`echo foo\n bar`
* // We should run `["echo", "foo\n", "bar"]`
*
* ChildProcess.exec`echo foo
*  bar`
* // We should run `["echo", "foo", "bar]`
* ```
*
* The problem is that when we evaluate the template string for both of the above
* commands, we will end up with the same string "echo foo\n bar".
*
* What we really want is to include the escaped character in the arguments for
* the first command, since it was written explicitly by the user.
*
* This is why also having access to the raw template string is useful - in a
* template string, there are two representations of the same string:
* 1. `template`     - The processed string (escape sequences are evaluated).
* 2. `template.raw` - The raw string (escape sequences are literal).
*/
const splitByWhitespaces = (template, rawTemplate) => {
	if (rawTemplate.length === 0) return {
		tokens: [],
		hasLeadingWhitespace: false,
		hasTrailingWhitespace: false
	};
	const hasLeadingWhitespace = DELIMITERS.has(rawTemplate[0]);
	const tokens = [];
	let templateCursor = 0;
	for (let templateIndex = 0, rawIndex = 0; templateIndex < template.length; templateIndex += 1, rawIndex += 1) {
		const rawCharacter = rawTemplate[rawIndex];
		if (DELIMITERS.has(rawCharacter)) {
			if (templateCursor !== templateIndex) tokens.push(template.slice(templateCursor, templateIndex));
			templateCursor = templateIndex + 1;
		} else if (rawCharacter === "\\") {
			const nextRawCharacter = rawTemplate[rawIndex + 1];
			if (nextRawCharacter === "\n") {
				templateIndex -= 1;
				rawIndex += 1;
			} else if (nextRawCharacter === "u" && rawTemplate[rawIndex + 2] === "{") {
				const end = rawTemplate.indexOf("}", rawIndex + 3);
				if (parseInt(rawTemplate.slice(rawIndex + 3, end), 16) > 65535) templateIndex += 1;
				rawIndex = end;
			} else rawIndex += ESCAPE_LENGTH[nextRawCharacter] ?? 1;
		}
	}
	const hasTrailingWhitespace = templateCursor === template.length;
	if (!hasTrailingWhitespace) tokens.push(template.slice(templateCursor));
	return {
		tokens,
		hasLeadingWhitespace,
		hasTrailingWhitespace
	};
};
/**
* Concatenates two separate sets of string tokens together.
*
* If either set is empty or `isSeparated=false`, the last element of `prevTokens`
* and the first element of `nextTokens` will be joined into a single token.
*/
const concatTokens = (prevTokens, nextTokens, isSeparated) => isSeparated || prevTokens.length === 0 || nextTokens.length === 0 ? [...prevTokens, ...nextTokens] : [
	...prevTokens.slice(0, -1),
	`${prevTokens.at(-1)}${nextTokens.at(0)}`,
	...nextTokens.slice(1)
];
//#endregion
//#region src/subscription-env.ts
/**
* The environment variables that would move the Claude CLI off the
* subscription login. Pure and free of Effect imports.
*/
/**
* Environment variables that redirect the CLI away from its subscription
* login: an API key or token, a gateway, or another model provider (Bedrock,
* Vertex, Foundry, Claude Platform on AWS). Never forwarded: turns would bill
* another account, or fail against a gateway that was meant for another
* tool. The names are Claude Code's (code.claude.com/docs/en/env-vars).
*/
const SUBSCRIPTION_OVERRIDE_ENV_VARS = [
	"ANTHROPIC_API_KEY",
	"ANTHROPIC_AUTH_TOKEN",
	"ANTHROPIC_BASE_URL",
	"ANTHROPIC_FOUNDRY_API_KEY",
	"ANTHROPIC_FOUNDRY_AUTH_TOKEN",
	"ANTHROPIC_AWS_API_KEY",
	"CLAUDE_CODE_USE_BEDROCK",
	"CLAUDE_CODE_USE_MANTLE",
	"CLAUDE_CODE_USE_VERTEX",
	"CLAUDE_CODE_USE_FOUNDRY",
	"CLAUDE_CODE_USE_ANTHROPIC_AWS"
];
/**
* The Claude Code executable: `FX_CLAUDE_CLI_COMMAND` (a path or a name on
* `PATH`), or `claude`. Every launch, probe and auth check uses it.
*/
function claudeCommand(env = process.env) {
	const command = env.FX_CLAUDE_CLI_COMMAND?.trim();
	return command !== void 0 && command.length > 0 ? command : "claude";
}
/**
* The CLI's configuration directory for every launch, probe and auth check:
* `FX_CLAUDE_CLI_CONFIG_DIR` as `CLAUDE_CONFIG_DIR`, or nothing, which leaves
* an inherited `CLAUDE_CONFIG_DIR` (or the CLI's default) in place.
*/
function claudeConfigEnvironment(env = process.env) {
	const directory = env.FX_CLAUDE_CLI_CONFIG_DIR?.trim();
	return directory !== void 0 && directory.length > 0 ? { CLAUDE_CONFIG_DIR: directory } : {};
}
//#endregion
//#region node_modules/.pnpm/@effect+platform-node-shared@4.0.3_effect@4.0.3/node_modules/@effect/platform-node-shared/dist/internal/nodeChildProcessSpawner.js
const buildSpawnOptions = (options, base, platform) => {
	const detached = options.detached ?? platform !== "win32";
	return {
		...base,
		detached,
		shell: options.shell,
		windowsHide: options.windowsHide ?? !detached
	};
};
//#endregion
//#region node_modules/.pnpm/@effect+platform-node-shared@4.0.3_effect@4.0.3/node_modules/@effect/platform-node-shared/dist/internal/utils.js
/** @internal */
const handleErrnoException = (module, method) => (err, [path]) => {
	let reason = "Unknown";
	switch (err.code) {
		case "ENOENT":
			reason = "NotFound";
			break;
		case "EACCES":
			reason = "PermissionDenied";
			break;
		case "EEXIST":
			reason = "AlreadyExists";
			break;
		case "EISDIR":
			reason = "BadResource";
			break;
		case "ENOTDIR":
			reason = "BadResource";
			break;
		case "EBUSY":
			reason = "Busy";
			break;
		case "ELOOP": reason = "BadResource";
	}
	return systemError({
		_tag: reason,
		module,
		method,
		pathOrDescriptor: path,
		syscall: err.syscall,
		cause: err
	});
};
//#endregion
//#region node_modules/.pnpm/@effect+platform-node-shared@4.0.3_effect@4.0.3/node_modules/@effect/platform-node-shared/dist/NodeSink.js
/**
* Creates a `Sink` that writes chunks to a Node writable stream, respecting
* backpressure, mapping writable errors with `onError`, and ending the stream
* on completion unless `endOnDone` is `false`.
*
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const fromWritable = (options) => fromChannel$1(mapDone(fromWritableChannel(options), (_) => [_]));
/**
* Creates a `Channel` that pulls chunks from upstream and writes them to a
* Node writable stream, respecting backpressure and optionally ending the
* writable when upstream is done.
*
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const fromWritableChannel = (options) => fromTransform$1((pull) => {
	const writable = options.evaluate();
	return succeed$1(pullIntoWritable({
		...options,
		writable,
		pull
	}));
});
/**
* Writes Effect chunks into a Node writable stream.
*
* **When to use**
*
* Use to implement custom Node stream adapters that already have an upstream
* pull and need direct control over a writable stream.
*
* **Details**
*
* The loop waits for `drain` when needed, fails on writable errors, and ends
* the writable on upstream completion unless `endOnDone` is `false`.
*
* @stability unstable
* @category converting
* @since 4.0.0
*/
const pullIntoWritable = (options) => options.pull.pipe(flatMap((chunk) => {
	let i = 0;
	return callback$1((resume) => {
		let cancelled = false;
		const loop = () => {
			for (; i < chunk.length;) {
				if (cancelled) return;
				if (!options.writable.write(chunk[i++], options.encoding)) {
					if (!cancelled) options.writable.once("drain", loop);
					return;
				}
			}
			if (!cancelled) resume(void_);
		};
		loop();
		return sync(() => {
			cancelled = true;
			options.writable.off("drain", loop);
		});
	});
}), forever({ disableYield: true }), options.endOnDone !== false ? catchDone((_) => {
	if ("closed" in options.writable && options.writable.closed) return done$1(_);
	return callback$1((resume) => {
		const onFinish = () => resume(done$1(_));
		options.writable.once("finish", onFinish);
		options.writable.end();
		return sync(() => {
			options.writable.off("finish", onFinish);
		});
	});
}) : identity, raceFirst(callback$1((resume) => {
	const onError = (error) => resume(fail$2(options.onError(error)));
	options.writable.once("error", onError);
	return sync(() => {
		options.writable.off("error", onError);
	});
})));
//#endregion
//#region node_modules/.pnpm/@effect+platform-node-shared@4.0.3_effect@4.0.3/node_modules/@effect/platform-node-shared/dist/NodeStream.js
/**
* Adapters between Node streams and Effect streams, channels, and readables.
*
* This module is the stream boundary for Node APIs. It wraps `Readable` and
* `Duplex` values as Effect `Stream`s and `Channel`s, pipes Effect streams
* through Node duplex streams, exposes an Effect `Stream` back to Node as a
* `Readable`, and collects readable payloads into strings, array buffers, or
* `Uint8Array`s with optional byte limits.
*
* @stability unstable
* @since 4.0.0
*/
/**
* Converts a Node readable stream into an Effect `Stream`, reading chunks with
* an optional chunk size, mapping stream errors with `onError`, and destroying
* the readable on completion unless `closeOnDone` is `false`.
*
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const fromReadable = (options) => fromChannel(fromReadableChannel(options));
/**
* Creates a `Channel` that pulls chunks from a Node readable stream, mapping
* errors with `onError` and destroying the readable on completion unless
* `closeOnDone` is `false`.
*
* @stability unstable
* @category constructors
* @since 4.0.0
*/
const fromReadableChannel = (options) => fromTransform$1((_, scope) => readableToPullUnsafe({
	scope,
	readable: options.evaluate(),
	onError: options.onError ?? defaultOnError,
	chunkSize: options.chunkSize,
	closeOnDone: options.closeOnDone
}));
const readableToPullUnsafe = (options) => {
	const readable = options.readable;
	const closeOnDone = options.closeOnDone ?? true;
	const exit = options.exit ?? make$15(void 0);
	const latch = options.latch ?? makeUnsafe$4(false);
	function onReadable() {
		latch.openUnsafe();
	}
	function onError(error) {
		exit.current = fail$3(options.onError(error));
		latch.openUnsafe();
	}
	function onEnd() {
		exit.current = fail$3(Done());
		latch.openUnsafe();
	}
	readable.on("readable", onReadable);
	readable.once("error", onError);
	readable.once("end", onEnd);
	const pull = suspend$2(function loop() {
		let item = options.readable.read(options.chunkSize);
		if (item === null) {
			if (exit.current) return exit.current;
			if (readable.readableEnded) return fail$2(Done());
			latch.closeUnsafe();
			return flatMap(latch.await, loop);
		}
		const chunk = of(item);
		while (true) {
			item = options.readable.read(options.chunkSize);
			if (item === null) break;
			chunk.push(item);
		}
		return succeed$1(chunk);
	});
	return as(addFinalizer$1(options.scope, sync(() => {
		readable.off("readable", onReadable);
		readable.off("error", onError);
		readable.off("end", onEnd);
		if (closeOnDone && "closed" in options.readable && !options.readable.closed) options.readable.destroy();
	})), pull);
};
const defaultOnError = (error) => new UnknownError(error);
//#endregion
//#region node_modules/.pnpm/@effect+platform-node-shared@4.0.3_effect@4.0.3/node_modules/@effect/platform-node-shared/dist/NodeChildProcessSpawner.js
const toError = (error) => error instanceof globalThis.Error ? error : new globalThis.Error(String(error));
const toPlatformError = (method, error, command) => {
	const { commands } = flattenCommand(command);
	const commandStr = commands.reduce((acc, curr) => {
		const cmd = `${curr.command} ${curr.args.join(" ")}`;
		return acc.length === 0 ? cmd : `${acc} | ${cmd}`;
	}, "");
	return handleErrnoException("ChildProcess", method)(error, [commandStr]);
};
const processGroupGraceMillis = 1e3;
const processGroupPollIntervalMillis = 10;
/** The leader has not exited, or a member of its process group still exists. */
const isProcessAlive = (childProcess, exitSignal) => {
	if (!isDoneUnsafe(exitSignal)) return true;
	if (globalThis.process.platform === "win32") return false;
	try {
		globalThis.process.kill(-childProcess.pid, 0);
		return true;
	} catch {
		return false;
	}
};
const taskkill = (childProcess, onExit = () => {}) => NodeChildProcess.execFile("taskkill", [
	"/pid",
	String(childProcess.pid),
	"/T",
	"/F"
], { windowsHide: true }, onExit);
/**
* Layer that provides the `NodeChildProcessSpawner` implementation.
*
* @stability unstable
* @category layers
* @since 4.0.0
*/
const layer$3 = /*#__PURE__*/ effect(ChildProcessSpawner, /* @__PURE__ */ gen(function* () {
	const fs = yield* FileSystem;
	const path = yield* Path$1;
	const resolveWorkingDirectory = fnUntraced(function* (options) {
		if (isUndefined(options.cwd)) return void 0;
		yield* fs.access(options.cwd);
		return path.resolve(options.cwd);
	});
	const resolveEnvironment = (options) => {
		return options.extendEnv ? {
			...globalThis.process.env,
			...options.env
		} : options.env;
	};
	const inputToStdioOption = (input) => isStream(input) ? "pipe" : input;
	const outputToStdioOption = (input) => isSink(input) ? "pipe" : input;
	const resolveStdinOption = (options) => {
		const defaultConfig = {
			stream: "pipe",
			encoding: "utf-8",
			endOnDone: true
		};
		if (isUndefined(options.stdin)) return defaultConfig;
		if (typeof options.stdin === "string") return {
			...defaultConfig,
			stream: options.stdin
		};
		if (isStream(options.stdin)) return {
			...defaultConfig,
			stream: options.stdin
		};
		return {
			stream: options.stdin.stream,
			encoding: options.stdin.encoding ?? defaultConfig.encoding,
			endOnDone: options.stdin.endOnDone ?? defaultConfig.endOnDone
		};
	};
	const resolveOutputOption = (options, streamName) => {
		const option = options[streamName];
		if (isUndefined(option)) return { stream: "pipe" };
		if (typeof option === "string") return { stream: option };
		if (isSink(option)) return { stream: option };
		return { stream: option.stream };
	};
	const resolveAdditionalFds = (options) => {
		if (isUndefined(options.additionalFds)) return [];
		const result = [];
		for (const [name, config] of Object.entries(options.additionalFds)) {
			const fd = parseFdName(name);
			if (isNotUndefined(fd)) result.push({
				fd,
				config
			});
		}
		return result.sort((a, b) => a.fd - b.fd);
	};
	const buildStdioArray = (stdinConfig, stdoutConfig, stderrConfig, additionalFds) => {
		const stdio = [
			inputToStdioOption(stdinConfig.stream),
			outputToStdioOption(stdoutConfig.stream),
			outputToStdioOption(stderrConfig.stream)
		];
		if (additionalFds.length === 0) return stdio;
		const maxFd = additionalFds.reduce((max, { fd }) => Math.max(max, fd), 2);
		for (let i = 3; i <= maxFd; i++) stdio[i] = "ignore";
		for (const { fd } of additionalFds) stdio[fd] = "pipe";
		return stdio;
	};
	const setupAdditionalFds = fnUntraced(function* (command, childProcess, additionalFds) {
		if (additionalFds.length === 0) return {
			getInputFd: () => drain,
			getOutputFd: () => empty
		};
		const inputSinks = /* @__PURE__ */ new Map();
		const outputStreams = /* @__PURE__ */ new Map();
		for (const { config, fd } of additionalFds) {
			const nodeStream = childProcess.stdio[fd];
			switch (config.type) {
				case "input": {
					let sink = drain;
					if (nodeStream && "write" in nodeStream) sink = fromWritable({
						evaluate: () => nodeStream,
						onError: (error) => toPlatformError(`fromWritable(fd${fd})`, toError(error), command)
					});
					if (config.stream) yield* forkScoped(run$3(config.stream, sink));
					inputSinks.set(fd, sink);
					break;
				}
				case "output": {
					let stream = empty;
					if (nodeStream && "read" in nodeStream) {
						const passThrough = new PassThrough();
						nodeStream.on("error", (error) => passThrough.destroy(error));
						nodeStream.pipe(passThrough);
						stream = fromReadable({
							evaluate: () => passThrough,
							onError: (error) => toPlatformError(`fromReadable(fd${fd})`, toError(error), command)
						});
					}
					if (config.sink) stream = transduce(stream, config.sink);
					outputStreams.set(fd, stream);
					break;
				}
			}
		}
		return {
			getInputFd: (fd) => inputSinks.get(fd) ?? drain,
			getOutputFd: (fd) => outputStreams.get(fd) ?? empty
		};
	});
	const setupChildStdin = (command, childProcess, config) => suspend$2(() => {
		let sink = drain;
		if (isNotNull(childProcess.stdin)) sink = fromWritable({
			evaluate: () => childProcess.stdin,
			onError: (error) => toPlatformError("fromWritable(stdin)", toError(error), command),
			endOnDone: config.endOnDone,
			encoding: config.encoding
		});
		if (isStream(config.stream)) return as(forkScoped(run$3(config.stream, sink)), sink);
		return succeed$1(sink);
	});
	const setupChildOutputStreams = (command, childProcess, stdoutConfig, stderrConfig) => {
		let stdout = childProcess.stdout ? (() => {
			const passThrough = new PassThrough();
			childProcess.stdout.on("error", (error) => passThrough.destroy(error));
			childProcess.stdout.pipe(passThrough);
			return fromReadable({
				evaluate: () => passThrough,
				onError: (error) => toPlatformError("fromReadable(stdout)", toError(error), command)
			});
		})() : empty;
		let stderr = childProcess.stderr ? (() => {
			const passThrough = new PassThrough();
			childProcess.stderr.on("error", (error) => passThrough.destroy(error));
			childProcess.stderr.pipe(passThrough);
			return fromReadable({
				evaluate: () => passThrough,
				onError: (error) => toPlatformError("fromReadable(stderr)", toError(error), command)
			});
		})() : empty;
		if (isSink(stdoutConfig.stream)) stdout = transduce(stdout, stdoutConfig.stream);
		if (isSink(stderrConfig.stream)) stderr = transduce(stderr, stderrConfig.stream);
		const all = merge(stdout, stderr);
		return {
			stdout,
			stderr,
			all
		};
	};
	const spawn = (command, spawnOptions) => callback$1((resume) => {
		const deferred = makeUnsafe$8();
		const handle = NodeChildProcess.spawn(command.command, command.args, spawnOptions);
		handle.on("error", (error) => {
			resume(fail$2(toPlatformError("spawn", error, command)));
		});
		handle.on("exit", (...args) => {
			doneUnsafe(deferred, succeed$4(args));
		});
		handle.on("spawn", () => {
			resume(succeed$1([handle, deferred]));
		});
		return sync(() => {
			handle.kill("SIGTERM");
		});
	});
	const killProcessGroup = (command, childProcess, signal) => {
		if (globalThis.process.platform === "win32") return callback$1((resume) => {
			taskkill(childProcess, (error) => {
				if (error) resume(fail$2(toPlatformError("kill", toError(error), command)));
				else resume(void_);
			});
		});
		return try_({
			try: () => {
				globalThis.process.kill(-childProcess.pid, signal);
			},
			catch: (error) => toPlatformError("kill", toError(error), command)
		});
	};
	const killProcessGroupOnExit = (childProcess, signal) => {
		if (globalThis.process.platform === "win32") {
			taskkill(childProcess);
			return;
		}
		try {
			globalThis.process.kill(-childProcess.pid, signal);
		} catch {}
	};
	const killProcess = (command, childProcess, signal) => suspend$2(() => {
		if (!childProcess.kill(signal)) {
			const error = new globalThis.Error("Failed to kill child process");
			return fail$2(toPlatformError("kill", error, command));
		}
		return void_;
	});
	/** Waits for the leader and its process group, bounded by native time. */
	const awaitProcessExit = (childProcess, exitSignal, timeoutMillis) => callback$1((resume) => {
		const deadline = Date.now() + timeoutMillis;
		let timer;
		const stop = () => {
			clearTimeout(timer);
			childProcess.removeListener("exit", poll);
		};
		const poll = () => {
			clearTimeout(timer);
			if (Date.now() >= deadline || !isProcessAlive(childProcess, exitSignal)) {
				stop();
				resume(void_);
				return;
			}
			timer = setTimeout(poll, processGroupPollIntervalMillis);
		};
		childProcess.on("exit", poll);
		poll();
		return sync(stop);
	});
	const terminateProcessGroup = fnUntraced(function* (command, childProcess, exitSignal, options) {
		const signalGroup = (signal) => killProcessGroup(command, childProcess, signal).pipe(catch_(() => killProcess(command, childProcess, signal)));
		yield* signalGroup(options?.killSignal ?? "SIGTERM");
		if (isUndefined(options?.forceKillAfter)) yield* awaitProcessExit(childProcess, exitSignal, processGroupGraceMillis);
		else {
			yield* awaitProcessExit(childProcess, exitSignal, toMillis(options.forceKillAfter));
			if (isProcessAlive(childProcess, exitSignal)) {
				yield* signalGroup("SIGKILL");
				yield* awaitProcessExit(childProcess, exitSignal, processGroupGraceMillis);
			}
		}
		yield* _await(exitSignal);
	});
	/**
	* Get the appropriate source stream from a process handle based on the
	* `from` pipe option.
	*/
	const getSourceStream = (handle, from) => {
		const fromOption = from ?? "stdout";
		switch (fromOption) {
			case "stdout": return handle.stdout;
			case "stderr": return handle.stderr;
			case "all": return handle.all;
			default: {
				const fd = parseFdName(fromOption);
				if (isNotUndefined(fd)) return handle.getOutputFd(fd);
				return handle.stdout;
			}
		}
	};
	const spawnCommand = fnUntraced(function* (cmd) {
		switch (cmd._tag) {
			case "StandardCommand": {
				const stdinConfig = resolveStdinOption(cmd.options);
				const stdoutConfig = resolveOutputOption(cmd.options, "stdout");
				const stderrConfig = resolveOutputOption(cmd.options, "stderr");
				const resolvedAdditionalFds = resolveAdditionalFds(cmd.options);
				let isReferenced = true;
				const cwd = yield* resolveWorkingDirectory(cmd.options);
				const env = resolveEnvironment(cmd.options);
				const stdio = buildStdioArray(stdinConfig, stdoutConfig, stderrConfig, resolvedAdditionalFds);
				const [childProcess, exitSignal] = yield* acquireRelease(spawn(cmd, buildSpawnOptions(cmd.options, {
					cwd,
					env,
					stdio
				}, process.platform)), fnUntraced(function* ([childProcess, exitSignal]) {
					if (yield* isDone(exitSignal)) {
						const [code] = yield* _await(exitSignal);
						if (code !== 0 && isNotNull(code)) yield* ignore(terminateProcessGroup(cmd, childProcess, exitSignal, cmd.options));
						else if (isReferenced && process.platform !== "win32" && cmd.options.detached !== false) yield* ignore(terminateProcessGroup(cmd, childProcess, exitSignal, cmd.options));
						return;
					}
					if (!isReferenced) return;
					yield* ignore(terminateProcessGroup(cmd, childProcess, exitSignal, cmd.options));
				}));
				const pid = ProcessId(childProcess.pid);
				childProcess.on("exit", (code) => {
					if (code !== 0 && isNotNull(code)) killProcessGroupOnExit(childProcess, cmd.options.killSignal ?? "SIGTERM");
				});
				const reref = sync(() => {
					if (!isReferenced) {
						childProcess.ref();
						isReferenced = true;
					}
				});
				const unref = sync(() => {
					if (isReferenced) {
						childProcess.unref();
						isReferenced = false;
					}
					return reref;
				});
				const stdin = yield* setupChildStdin(cmd, childProcess, stdinConfig);
				const { all, stderr, stdout } = setupChildOutputStreams(cmd, childProcess, stdoutConfig, stderrConfig);
				const { getInputFd, getOutputFd } = yield* setupAdditionalFds(cmd, childProcess, resolvedAdditionalFds);
				const isRunning = map$3(isDone(exitSignal), (done) => !done);
				const exitCode = flatMap(_await(exitSignal), ([code, signal]) => {
					if (isNotNull(code)) return succeed$1(ExitCode(code));
					const error = new globalThis.Error(`Process interrupted due to receipt of signal: '${signal}'`);
					return fail$2(toPlatformError("exitCode", error, cmd));
				});
				const kill = (options) => terminateProcessGroup(cmd, childProcess, exitSignal, options);
				return makeHandle({
					pid,
					exitCode,
					isRunning,
					kill,
					stdin,
					stdout,
					stderr,
					all,
					getInputFd,
					getOutputFd,
					unref
				});
			}
			case "PipedCommand": {
				const { commands, pipeOptions } = flattenCommand(cmd);
				const [root, ...pipeline] = commands;
				const handles = [yield* spawnCommand(root)];
				for (let i = 0; i < pipeline.length; i++) {
					const command = pipeline[i];
					const options = pipeOptions[i] ?? {};
					const stdinConfig = resolveStdinOption(command.options);
					const sourceStream = unwrap(succeed$1(getSourceStream(handles[handles.length - 1], options.from)));
					const toOption = options.to ?? "stdin";
					if (toOption === "stdin") handles.push(yield* spawnCommand(make$2(command.command, command.args, {
						...command.options,
						stdin: {
							...stdinConfig,
							stream: sourceStream
						}
					})));
					else {
						const fd = parseFdName(toOption);
						if (isNotUndefined(fd)) {
							const fdName$1 = fdName(fd);
							const existingFds = command.options.additionalFds ?? {};
							handles.push(yield* spawnCommand(make$2(command.command, command.args, {
								...command.options,
								additionalFds: {
									...existingFds,
									[fdName$1]: {
										type: "input",
										stream: sourceStream
									}
								}
							})));
						} else handles.push(yield* spawnCommand(make$2(command.command, command.args, {
							...command.options,
							stdin: {
								...stdinConfig,
								stream: sourceStream
							}
						})));
					}
				}
				const handle = handles[handles.length - 1];
				const kill = (options) => forEach$1([...handles].reverse(), (handle) => ignore(handle.kill(options)), { discard: true });
				const unref = gen(function* () {
					const rerefs = [];
					for (const handle of handles) rerefs.push(yield* handle.unref);
					return forEach$1([...rerefs].reverse(), (reref) => reref, { discard: true });
				});
				return makeHandle({
					pid: handle.pid,
					exitCode: handle.exitCode,
					isRunning: handle.isRunning,
					kill,
					stdin: handles[0].stdin,
					stdout: handle.stdout,
					stderr: handle.stderr,
					all: handle.all,
					getInputFd: handle.getInputFd,
					getOutputFd: handle.getOutputFd,
					unref
				});
			}
		}
	});
	return make$3(spawnCommand);
}));
/**
* Flattens a `Command` into an array of `StandardCommand`s along with pipe
* options for each connection.
*
* @stability unstable
* @category transforming
* @since 4.0.0
*/
const flattenCommand = (command) => {
	const commands = [];
	const pipeOptions = [];
	const flatten = (cmd) => {
		switch (cmd._tag) {
			case "StandardCommand":
				commands.push(cmd);
				break;
			case "PipedCommand":
				flatten(cmd.left);
				pipeOptions.push(cmd.options);
				flatten(cmd.right);
		}
	};
	flatten(command);
	if (commands.length === 0) throw new Error("flattenCommand produced empty commands array");
	const [first, ...rest] = commands;
	return {
		commands: [first, ...rest],
		pipeOptions
	};
};
//#endregion
//#region node_modules/.pnpm/@effect+platform-node-shared@4.0.3_effect@4.0.3/node_modules/@effect/platform-node-shared/dist/NodeCrypto.js
/**
* Node-compatible implementation of Effect's `Crypto` service.
*
* This module builds the service from `node:crypto`, using `randomBytes` for
* random data and `createHash` for supported digest algorithms. It exports
* `make` as the concrete service value and `layer` for providing it through
* Effect context.
*
* @stability unstable
* @since 1.0.0
*/
const toHashAlgorithm = (algorithm) => {
	switch (algorithm) {
		case "SHA-1": return "sha1";
		case "SHA-256": return "sha256";
		case "SHA-384": return "sha384";
		case "SHA-512": return "sha512";
	}
};
const digest = (algorithm, data) => try_({
	try: () => Uint8Array.from(NodeCrypto.createHash(toHashAlgorithm(algorithm)).update(data).digest()),
	catch: (cause) => systemError({
		module: "Crypto",
		method: "digest",
		_tag: "Unknown",
		description: "Could not compute digest",
		cause
	})
});
/**
* Layer that provides the Node.js Crypto service implementation.
*
* @stability unstable
* @category layers
* @since 1.0.0
*/
const layer$2 = /*#__PURE__*/ succeed$2(Crypto, /* @__PURE__ */ make$9({
	randomBytes: NodeCrypto.randomBytes,
	digest
}));
//#endregion
//#region node_modules/.pnpm/@effect+platform-node-shared@4.0.3_effect@4.0.3/node_modules/@effect/platform-node-shared/dist/NodeFileSystem.js
/**
* Shared Node-compatible implementation of Effect's `FileSystem` service.
*
* This module adapts Node's `node:fs`, `node:os`, and `node:path` APIs into a
* `FileSystem` layer for Effect programs running on Node-compatible runtimes.
* Platform packages use it to provide file and directory I/O, permissions,
* links, metadata, temporary files and directories, and file watching through
* the shared `FileSystem` service.
*
* @stability unstable
* @since 4.0.0
*/
const handleBadArgument = (method) => (err) => badArgument({
	module: "FileSystem",
	method,
	description: err.message ?? String(err)
});
const bigintToNumber = (value, field) => {
	const number = Number(value);
	if (!Number.isSafeInteger(number)) throw new RangeError(`${field} exceeds the safe integer range: ${value}`);
	return number;
};
const bigintToNumberOption = (value) => flatMap$4(fromNullishOr(value), toNumber);
const positionToNumber = (position, method) => try_({
	try: () => bigintToNumber(position, "position"),
	catch: handleBadArgument(method)
});
const access = /*#__PURE__*/ (() => {
	const nodeAccess = /*#__PURE__*/ effectify(NFS.access, /*#__PURE__*/ handleErrnoException("FileSystem", "access"), /*#__PURE__*/ handleBadArgument("access"));
	return (path, options) => {
		let mode = NFS.constants.F_OK;
		if (options?.readable) mode |= NFS.constants.R_OK;
		if (options?.writable) mode |= NFS.constants.W_OK;
		return nodeAccess(path, mode);
	};
})();
const copy = /*#__PURE__*/ (() => {
	const nodeCp = /*#__PURE__*/ effectify(NFS.cp, /*#__PURE__*/ handleErrnoException("FileSystem", "copy"), /*#__PURE__*/ handleBadArgument("copy"));
	return (fromPath, toPath, options) => nodeCp(fromPath, toPath, {
		force: options?.overwrite ?? false,
		preserveTimestamps: options?.preserveTimestamps ?? false,
		recursive: true
	});
})();
const copyFile = /*#__PURE__*/ (() => {
	const nodeCopyFile = /*#__PURE__*/ effectify(NFS.copyFile, /*#__PURE__*/ handleErrnoException("FileSystem", "copyFile"), /*#__PURE__*/ handleBadArgument("copyFile"));
	return (fromPath, toPath) => nodeCopyFile(fromPath, toPath);
})();
const chmod = /*#__PURE__*/ (() => {
	const nodeChmod = /*#__PURE__*/ effectify(NFS.chmod, /*#__PURE__*/ handleErrnoException("FileSystem", "chmod"), /*#__PURE__*/ handleBadArgument("chmod"));
	return (path, mode) => nodeChmod(path, mode);
})();
const chown = /*#__PURE__*/ (() => {
	const nodeChown = /*#__PURE__*/ effectify(NFS.chown, /*#__PURE__*/ handleErrnoException("FileSystem", "chown"), /*#__PURE__*/ handleBadArgument("chown"));
	return (path, uid, gid) => nodeChown(path, uid, gid);
})();
const glob = /*#__PURE__*/ (() => {
	const nodeGlob = /*#__PURE__*/ effectify(NFS.glob, /*#__PURE__*/ handleErrnoException("FileSystem", "glob"), /*#__PURE__*/ handleBadArgument("glob"));
	return (pattern, options) => nodeGlob(pattern, {
		cwd: options?.root,
		exclude: options?.exclude
	});
})();
const link = /*#__PURE__*/ (() => {
	const nodeLink = /*#__PURE__*/ effectify(NFS.link, /*#__PURE__*/ handleErrnoException("FileSystem", "link"), /*#__PURE__*/ handleBadArgument("link"));
	return (existingPath, newPath) => nodeLink(existingPath, newPath);
})();
const makeDirectory = /*#__PURE__*/ (() => {
	const nodeMkdir = /*#__PURE__*/ effectify(NFS.mkdir, /*#__PURE__*/ handleErrnoException("FileSystem", "makeDirectory"), /*#__PURE__*/ handleBadArgument("makeDirectory"));
	return (path, options) => nodeMkdir(path, {
		recursive: options?.recursive ?? false,
		mode: options?.mode
	});
})();
const makeTempDirectoryFactory = (method) => {
	const nodeMkdtemp = effectify(NFS.mkdtemp, handleErrnoException("FileSystem", method), handleBadArgument(method));
	return (options) => suspend$2(() => {
		const prefix = options?.prefix ?? "";
		const directory = typeof options?.directory === "string" ? Path.join(options.directory, ".") : OS.tmpdir();
		return nodeMkdtemp(prefix ? Path.join(directory, prefix) : directory + "/");
	});
};
const makeTempDirectory = /*#__PURE__*/ makeTempDirectoryFactory("makeTempDirectory");
const removeFactory = (method) => {
	const nodeRm = effectify(NFS.rm, handleErrnoException("FileSystem", method), handleBadArgument(method));
	return (path, options) => nodeRm(path, {
		recursive: options?.recursive ?? false,
		force: options?.force ?? false
	});
};
const remove = /*#__PURE__*/ removeFactory("remove");
const makeTempDirectoryScoped = /*#__PURE__*/ (() => {
	const makeDirectory = /*#__PURE__*/ makeTempDirectoryFactory("makeTempDirectoryScoped");
	const removeDirectory = /*#__PURE__*/ removeFactory("makeTempDirectoryScoped");
	return (options) => acquireRelease(makeDirectory(options), (directory) => orDie(removeDirectory(directory, { recursive: true })));
})();
const openFlagBits = (flag) => {
	const { O_APPEND, O_CREAT, O_EXCL, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY } = NFS.constants;
	switch (flag) {
		case "r": return O_RDONLY;
		case "r+": return O_RDWR;
		case "w": return O_TRUNC | O_CREAT | O_WRONLY;
		case "wx": return O_TRUNC | O_CREAT | O_WRONLY | O_EXCL;
		case "w+": return O_TRUNC | O_CREAT | O_RDWR;
		case "wx+": return O_TRUNC | O_CREAT | O_RDWR | O_EXCL;
		case "a": return O_APPEND | O_CREAT | O_WRONLY;
		case "ax": return O_APPEND | O_CREAT | O_WRONLY | O_EXCL;
		case "a+": return O_APPEND | O_CREAT | O_RDWR;
		case "ax+": return O_APPEND | O_CREAT | O_RDWR | O_EXCL;
	}
};
const noFollowFlags = (method, flag) => suspend$2(() => {
	const { O_NOFOLLOW } = NFS.constants;
	if (process.platform === "win32" || typeof O_NOFOLLOW !== "number" || O_NOFOLLOW === 0) return fail$2(badArgument({
		module: "FileSystem",
		method,
		description: "noFollow is not supported on this platform"
	}));
	return succeed$1(openFlagBits(flag) | O_NOFOLLOW);
});
const openFactory = (method) => {
	const nodeOpen = effectify(NFS.open, handleErrnoException("FileSystem", method), handleBadArgument(method));
	const nodeClose = effectify(NFS.close, handleErrnoException("FileSystem", method), handleBadArgument(method));
	return (path, options) => pipe(acquireRelease(options?.noFollow === true ? flatMap(noFollowFlags(method, options.flag ?? "r"), (flags) => nodeOpen(path, flags, options.mode)) : nodeOpen(path, options?.flag ?? "r", options?.mode), (fd) => orDie(nodeClose(fd))), map$3((fd) => makeFile(fd, options?.flag?.startsWith("a") ?? false)));
};
const open = /*#__PURE__*/ openFactory("open");
const negativePosition = (method) => badArgument({
	module: "FileSystem",
	method,
	description: "Cannot read before the start of the file"
});
const makeFile = /*#__PURE__*/ (() => {
	const nodeReadFactory = (method) => effectify(NFS.read, handleErrnoException("FileSystem", method), handleBadArgument(method));
	const nodeRead = /*#__PURE__*/ nodeReadFactory("read");
	const nodeReadAlloc = /*#__PURE__*/ nodeReadFactory("readAlloc");
	const nodeStat = /*#__PURE__*/ effectify(NFS.fstat, /*#__PURE__*/ handleErrnoException("FileSystem", "stat"), /*#__PURE__*/ handleBadArgument("stat"));
	const nodeTruncate = /*#__PURE__*/ effectify(NFS.ftruncate, /*#__PURE__*/ handleErrnoException("FileSystem", "truncate"), /*#__PURE__*/ handleBadArgument("truncate"));
	const nodeSync = /*#__PURE__*/ effectify(NFS.fsync, /*#__PURE__*/ handleErrnoException("FileSystem", "sync"), /*#__PURE__*/ handleBadArgument("sync"));
	const nodeWriteFactory = (method) => effectify(NFS.write, handleErrnoException("FileSystem", method), handleBadArgument(method));
	const nodeWrite = /*#__PURE__*/ nodeWriteFactory("write");
	const nodeWriteAll = /*#__PURE__*/ nodeWriteFactory("writeAll");
	class FileImpl {
		[FileTypeId];
		fd;
		append;
		position = /*#__PURE__*/ BigInt(0);
		constructor(fd, append) {
			this[FileTypeId] = FileTypeId;
			this.fd = fd;
			this.append = append;
		}
		get stat() {
			return flatMap(nodeStat(this.fd, { bigint: true }), makeFileInfo);
		}
		get sync() {
			return nodeSync(this.fd);
		}
		seek(offset, from) {
			return suspend$2(() => {
				const position = from === "start" ? offset : this.position + offset;
				if (position < BigInt(0)) return fail$2(badArgument({
					module: "FileSystem",
					method: "seek",
					description: "Cannot seek before the start of the file"
				}));
				this.position = position;
				return succeed$1(position);
			});
		}
		read(buffer, options) {
			return suspend$2(() => {
				const explicit = options?.position;
				if (explicit !== void 0) return explicit < BigInt(0) ? fail$2(negativePosition("read")) : nodeRead(this.fd, {
					buffer,
					position: explicit
				});
				const position = this.position;
				return map$3(nodeRead(this.fd, {
					buffer,
					position
				}), (bytesRead) => {
					this.position = position + BigInt(bytesRead);
					return bytesRead;
				});
			});
		}
		readAlloc(size, options) {
			return suspend$2(() => {
				try {
					if (!Number.isInteger(size) || size < 0) throw new RangeError("size must be a non-negative integer");
					const explicit = options?.position;
					if (explicit !== void 0 && explicit < BigInt(0)) return fail$2(negativePosition("readAlloc"));
					const buffer = Buffer.allocUnsafeSlow(size);
					const position = explicit ?? this.position;
					return map$3(nodeReadAlloc(this.fd, {
						buffer,
						position
					}), (bytesRead) => {
						if (bytesRead === 0) return none();
						if (explicit === void 0) this.position = position + BigInt(bytesRead);
						if (bytesRead === size) return some(buffer);
						const dst = Buffer.allocUnsafeSlow(bytesRead);
						buffer.copy(dst, 0, 0, bytesRead);
						return some(dst);
					});
				} catch (cause) {
					return fail$2(handleBadArgument("readAlloc")(cause));
				}
			});
		}
		truncate(length) {
			return map$3(nodeTruncate(this.fd, length || void 0), () => {
				if (!this.append) {
					const len = BigInt(length ?? 0);
					if (this.position > len) this.position = len;
				}
			});
		}
		write(buffer) {
			return suspend$2(() => {
				const position = this.position;
				return flatMap(this.append ? succeed$1(void 0) : positionToNumber(position, "write"), (nodePosition) => map$3(nodeWrite(this.fd, buffer, void 0, void 0, nodePosition), (bytesWritten) => {
					if (!this.append) this.position = position + BigInt(bytesWritten);
					return bytesWritten;
				}));
			});
		}
		writeAllChunk(buffer) {
			return suspend$2(() => {
				const position = this.position;
				return flatMap(this.append ? succeed$1(void 0) : positionToNumber(position, "writeAll"), (nodePosition) => flatMap(nodeWriteAll(this.fd, buffer, void 0, void 0, nodePosition), (bytesWritten) => {
					if (bytesWritten === 0) return fail$2(systemError({
						module: "FileSystem",
						method: "writeAll",
						_tag: "WriteZero",
						pathOrDescriptor: this.fd,
						description: "write returned 0 bytes written"
					}));
					if (!this.append) this.position = position + BigInt(bytesWritten);
					return bytesWritten < buffer.length ? this.writeAllChunk(buffer.subarray(bytesWritten)) : void_;
				}));
			});
		}
		writeAll(buffer) {
			return buffer.length === 0 ? void_ : this.writeAllChunk(buffer);
		}
	}
	return (fd, append) => new FileImpl(fd, append);
})();
const makeTempFileFactory = (method) => {
	const makeDirectory = makeTempDirectoryFactory(method);
	return fnUntraced(function* (options) {
		const directory = yield* makeDirectory(options);
		const random = NodeCrypto.randomBytes(6).toString("hex");
		const name = Path.join(directory, options?.suffix ? `${random}${options.suffix}` : random);
		yield* writeFile(name, /* @__PURE__ */ new Uint8Array(0));
		return name;
	});
};
const makeTempFile = /*#__PURE__*/ makeTempFileFactory("makeTempFile");
const makeTempFileScoped = /*#__PURE__*/ (() => {
	const makeFile = /*#__PURE__*/ makeTempFileFactory("makeTempFileScoped");
	const removeDirectory = /*#__PURE__*/ removeFactory("makeTempFileScoped");
	return (options) => acquireRelease(makeFile(options), (file) => orDie(removeDirectory(Path.dirname(file), { recursive: true })));
})();
const readDirectory = (path, options) => tryPromise({
	try: () => NFS.promises.readdir(path, options),
	catch: (err) => handleErrnoException("FileSystem", "readDirectory")(err, [path])
});
const readFile = (path) => callback$1((resume, signal) => {
	try {
		NFS.readFile(path, { signal }, (err, data) => {
			if (err) resume(fail$2(handleErrnoException("FileSystem", "readFile")(err, [path])));
			else resume(succeed$1(data));
		});
	} catch (err) {
		resume(fail$2(handleBadArgument("readFile")(err)));
	}
});
const readLink = /*#__PURE__*/ (() => {
	const nodeReadLink = /*#__PURE__*/ effectify(NFS.readlink, /*#__PURE__*/ handleErrnoException("FileSystem", "readLink"), /*#__PURE__*/ handleBadArgument("readLink"));
	return (path) => nodeReadLink(path);
})();
const realPath = /*#__PURE__*/ (() => {
	const nodeRealPath = /*#__PURE__*/ effectify(NFS.realpath, /*#__PURE__*/ handleErrnoException("FileSystem", "realPath"), /*#__PURE__*/ handleBadArgument("realPath"));
	return (path) => nodeRealPath(path);
})();
const rename = /*#__PURE__*/ (() => {
	const nodeRename = /*#__PURE__*/ effectify(NFS.rename, /*#__PURE__*/ handleErrnoException("FileSystem", "rename"), /*#__PURE__*/ handleBadArgument("rename"));
	return (oldPath, newPath) => nodeRename(oldPath, newPath);
})();
const makeFileInfo = (stat) => try_({
	try: () => ({
		type: stat.isFile() ? "File" : stat.isDirectory() ? "Directory" : stat.isSymbolicLink() ? "SymbolicLink" : stat.isBlockDevice() ? "BlockDevice" : stat.isCharacterDevice() ? "CharacterDevice" : stat.isFIFO() ? "FIFO" : stat.isSocket() ? "Socket" : "Unknown",
		mtime: fromNullishOr(stat.mtime),
		atime: fromNullishOr(stat.atime),
		birthtime: fromNullishOr(stat.birthtime),
		dev: bigintToNumber(stat.dev, "dev"),
		rdev: bigintToNumberOption(stat.rdev),
		ino: bigintToNumberOption(stat.ino),
		mode: bigintToNumber(stat.mode, "mode"),
		nlink: bigintToNumberOption(stat.nlink),
		uid: bigintToNumberOption(stat.uid),
		gid: bigintToNumberOption(stat.gid),
		size: bytes(stat.size),
		blksize: stat.blksize !== void 0 ? some(bytes(stat.blksize)) : none(),
		blocks: bigintToNumberOption(stat.blocks)
	}),
	catch: handleBadArgument("stat")
});
const stat = /*#__PURE__*/ (() => {
	const nodeStat = /*#__PURE__*/ effectify(NFS.stat, /*#__PURE__*/ handleErrnoException("FileSystem", "stat"), /*#__PURE__*/ handleBadArgument("stat"));
	return (path) => flatMap(nodeStat(path, { bigint: true }), makeFileInfo);
})();
const symlink = /*#__PURE__*/ (() => {
	const nodeSymlink = /*#__PURE__*/ effectify(NFS.symlink, /*#__PURE__*/ handleErrnoException("FileSystem", "symlink"), /*#__PURE__*/ handleBadArgument("symlink"));
	return (target, path) => nodeSymlink(target, path);
})();
const truncate = /*#__PURE__*/ (() => {
	const nodeTruncate = /*#__PURE__*/ effectify(NFS.truncate, /*#__PURE__*/ handleErrnoException("FileSystem", "truncate"), /*#__PURE__*/ handleBadArgument("truncate"));
	return (path, length) => nodeTruncate(path, length);
})();
const utimes = /*#__PURE__*/ (() => {
	const nodeUtimes = /*#__PURE__*/ effectify(NFS.utimes, /*#__PURE__*/ handleErrnoException("FileSystem", "utime"), /*#__PURE__*/ handleBadArgument("utime"));
	return (path, atime, mtime) => nodeUtimes(path, atime, mtime);
})();
const watchNode = (path, info, options) => callback((queue) => acquireRelease(sync(() => {
	const directory = info.type === "Directory" ? path : Path.dirname(path);
	const watcher = NFS.watch(path, { recursive: options?.recursive ?? false }, (event, path) => {
		if (!path) return;
		switch (event) {
			case "rename":
				runFork(matchEffect(stat(Path.resolve(directory, path)), {
					onSuccess: (_) => offer(queue, {
						_tag: "Create",
						path
					}),
					onFailure: (_) => offer(queue, {
						_tag: "Remove",
						path
					})
				}));
				return;
			case "change":
				offerUnsafe(queue, {
					_tag: "Update",
					path
				});
				return;
		}
	});
	watcher.on("error", (error) => {
		failCauseUnsafe(queue, fail$4(systemError({
			module: "FileSystem",
			_tag: "Unknown",
			method: "watch",
			pathOrDescriptor: path,
			cause: error
		})));
	});
	watcher.on("close", () => {
		endUnsafe(queue);
	});
	return watcher;
}), (watcher) => sync(() => watcher.close())));
const watch = (backend, path, options) => stat(path).pipe(map$3((stat) => backend.pipe(flatMap$4((_) => _.register(path, stat, options)), getOrElse(() => watchNode(path, stat, options)))), unwrap);
const writeFile = (path, data, options) => callback$1((resume, signal) => {
	try {
		NFS.writeFile(path, data, {
			signal,
			flag: options?.flag,
			mode: options?.mode
		}, (err) => {
			if (err) resume(fail$2(handleErrnoException("FileSystem", "writeFile")(err, [path])));
			else resume(void_);
		});
	} catch (err) {
		resume(fail$2(handleBadArgument("writeFile")(err)));
	}
});
const makeFileSystem = /*#__PURE__*/ map$3(/*#__PURE__*/ serviceOption(WatchBackend), (backend) => make$12({
	access,
	chmod,
	chown,
	copy,
	copyFile,
	glob,
	link,
	makeDirectory,
	makeTempDirectory,
	makeTempDirectoryScoped,
	makeTempFile,
	makeTempFileScoped,
	open,
	readDirectory,
	readFile,
	readLink,
	realPath,
	remove,
	rename,
	stat,
	symlink,
	truncate,
	utimes,
	watch(path, options) {
		return watch(backend, path, options);
	},
	writeFile
}));
/**
* Provides the `FileSystem` service backed by Node filesystem APIs, including
* file operations, directory operations, links, metadata, and file watching.
*
* @stability unstable
* @category layers
* @since 4.0.0
*/
const layer$1 = /*#__PURE__*/ effect(FileSystem)(makeFileSystem);
//#endregion
//#region node_modules/.pnpm/@effect+platform-node-shared@4.0.3_effect@4.0.3/node_modules/@effect/platform-node-shared/dist/NodePath.js
/**
* Node-backed provider for Effect's `Path` service.
*
* This module turns Node's `node:path` and `node:url` APIs into `Path` layers.
* `layer` uses the host platform path implementation, while `layerPosix` and
* `layerWin32` provide fixed POSIX and Windows variants. All three layers also
* include helpers for converting between file paths and file URLs.
*
* @stability unstable
* @since 4.0.0
*/
const fileUrlOps = (windows) => ({
	fromFileUrl: (url) => try_({
		try: () => NodeUrl.fileURLToPath(url, { windows }),
		catch: (cause) => new BadArgument({
			module: "Path",
			method: "fromFileUrl",
			cause
		})
	}),
	toFileUrl: (path) => try_({
		try: () => NodeUrl.pathToFileURL(path, { windows }),
		catch: (cause) => new BadArgument({
			module: "Path",
			method: "toFileUrl",
			cause
		})
	})
});
({
	...Path.posix,
	.../*#__PURE__*/ fileUrlOps(false)
});
({
	...Path.win32,
	.../*#__PURE__*/ fileUrlOps(true)
});
//#endregion
//#region src/node-platform.ts
/**
* Node implementations of the platform services the provider uses.
*
* Imported from `@effect/platform-node-shared`'s narrow entrypoints, never
* its barrel: the barrel also loads the socket, cluster and `ws` modules,
* which costs every start about 80 ms and 25 MB for nothing.
*/
/** Node `FileSystem` and `Path`. */
const nodeFileSystemLayer = mergeAll(layer$1, /* @__PURE__ */ succeed$2(Path$1)({
	[TypeId$7]: TypeId$7,
	...Path,
	.../*#__PURE__*/ fileUrlOps(void 0)
}));
/** Node `Crypto`: random ids. */
const nodeCryptoLayer = layer$2;
/** Node `ChildProcessSpawner`: launches the CLI and the scripts' commands. */
const nodeChildProcessSpawnerLayer = layer$3.pipe(provide$3(nodeFileSystemLayer));
const stateHome = option(NonEmptyString("XDG_STATE_HOME")).pipe(orElseSucceed(() => none()));
const traceOverride = option(NonEmptyString("FX_CLAUDE_CLI_TRACE")).pipe(orElseSucceed(() => none()));
/**
* The default trace directory: `$XDG_STATE_HOME/fx-claude-cli/traces`, or
* `~/.local/state/fx-claude-cli/traces`.
*/
const defaultTraceDirectory = gen(function* () {
	const path = yield* Path$1;
	const state = getOrElse(yield* stateHome, () => path.join(homedir(), ".local", "state"));
	return path.join(state, "fx-claude-cli", "traces");
});
gen(function* () {
	return (yield* Path$1).join(yield* defaultTraceDirectory, "runs");
});
/** The daily trace file name for a moment in time, in UTC. */
const dailyTraceFileName = (timeMillis) => `${new Date(timeMillis).toISOString().slice(0, 10)}.ndjson`;
/** What `FX_CLAUDE_CLI_TRACE` selects: unset is the daily default. */
const resolveTraceTarget = gen(function* () {
	const path = yield* Path$1;
	const override = yield* traceOverride;
	if (isNone(override)) return {
		_tag: "TraceDaily",
		directory: yield* defaultTraceDirectory
	};
	if (override.value.trim().toLowerCase() === "off") return { _tag: "TraceDisabled" };
	return {
		_tag: "TraceFile",
		path: path.resolve(override.value)
	};
});
//#endregion
//#region src/tracing.ts
/**
* Span sink for the provider: every Effect span and log line as NDJSON.
*
* Traces are how this provider is debugged and verified (`scripts/trace.ts`).
* The sink is on by default and writes one file per day under the user's
* state directory; `FX_CLAUDE_CLI_TRACE=<path>` redirects it and `=off`
* disables it (see `src/trace-location.ts`). One record is appended when a
* span starts, one for each span event, and one when the span ends.
*
* Records are not a transcript: they never carry prompt text, tool arguments
* or tool results. Callers attach ids, names, sizes and counts only.
*/
/** Longest rendered failure kept on an `end` record. */
const TRACE_ERROR_LIMIT_CHARS = 4e3;
const nanosToMillis = (nanos) => Number(nanos) / 1e6;
/** JSON has no bigint; anything else unserializable is dropped by `JSON.stringify`. */
const traceJsonReplacer = (_key, value) => typeof value === "bigint" ? value.toString() : value;
const traceSpanLinks = (links) => links.map((link) => ({
	traceId: link.span.traceId,
	spanId: link.span.spanId
}));
const parentSpanIdOf = (span) => match$3(span.parent, {
	onNone: () => null,
	onSome: (parent) => parent.spanId
});
const traceSpanStatus = (exit) => {
	if (isSuccess(exit)) return "ok";
	return hasInterruptsOnly(exit.cause) ? "interrupted" : "error";
};
const traceSpanError = (exit) => {
	if (isSuccess(exit) || hasInterruptsOnly(exit.cause)) return null;
	return pretty(exit.cause).slice(0, TRACE_ERROR_LIMIT_CHARS);
};
/**
* Appends records to the file `pathFor` names for each record's time. A
* failed write turns the sink off for the rest of the runtime: tracing must
* never be able to fail an episode.
*/
const traceRecordWriter = (pathFor) => {
	let writable = true;
	return (record) => {
		if (!writable) return;
		try {
			appendFileSync(pathFor(record.timeMs), JSON.stringify(record, traceJsonReplacer) + "\n", { mode: 384 });
		} catch {
			writable = false;
		}
	};
};
/**
* Record an event on a span now. For events that belong to a span other than
* the current one, which `Effect.log*` cannot address.
*/
const recordSpanEvent = (span, name, attributes) => clockWith((clock) => sync(() => span.event(name, clock.currentTimeNanosUnsafe(), attributes)));
/** A native span that also reports its start, events and end to the file. */
var FileTraceSpan = class extends NativeSpan {
	writeRecord;
	constructor(options, writeRecord) {
		super(options);
		this.writeRecord = writeRecord;
		writeRecord({
			kind: "start",
			name: this.name,
			traceId: this.traceId,
			spanId: this.spanId,
			parentSpanId: parentSpanIdOf(this),
			pid: process.pid,
			timeMs: nanosToMillis(options.startTime),
			links: traceSpanLinks(this.links)
		});
	}
	event(name, startTime, attributes) {
		super.event(name, startTime, attributes);
		this.writeRecord({
			kind: "event",
			name,
			traceId: this.traceId,
			spanId: this.spanId,
			pid: process.pid,
			timeMs: nanosToMillis(startTime),
			attributes: attributes ?? {}
		});
	}
	end(endTime, exit) {
		super.end(endTime, exit);
		this.writeRecord({
			kind: "end",
			name: this.name,
			traceId: this.traceId,
			spanId: this.spanId,
			parentSpanId: parentSpanIdOf(this),
			pid: process.pid,
			timeMs: nanosToMillis(endTime),
			durMs: nanosToMillis(endTime - this.startTime),
			status: traceSpanStatus(exit),
			error: traceSpanError(exit),
			attributes: Object.fromEntries(this.attributes),
			links: traceSpanLinks(this.links)
		});
	}
};
const fileTracer = (pathFor) => {
	const writeRecord = traceRecordWriter(pathFor);
	return make$25({ span: (options) => new FileTraceSpan(options, writeRecord) });
};
/**
* Replaces Effect's console logger, which would mix into the server's request log. Every `Effect.log*` call becomes an event on the current span.
*/
const spanEventLoggerLayer = layer$4([tracerLogger]);
const MILLIS_PER_DAY = 864e5;
/** Remove trace files whose last write is older than the retention window. */
const pruneTraceDirectory = fn("Tracing.pruneTraceDirectory")(function* (directory) {
	const fs = yield* FileSystem;
	const path = yield* Path$1;
	const cutoff = (yield* currentTimeMillis) - 7 * MILLIS_PER_DAY;
	const names = yield* fs.readDirectory(directory);
	let removed = 0;
	for (const name of names) {
		if (!name.endsWith(".ndjson")) continue;
		const file = path.join(directory, name);
		const info = yield* fs.stat(file);
		if (getOrElse(info.mtime, () => /* @__PURE__ */ new Date()).getTime() >= cutoff) continue;
		yield* fs.remove(file);
		removed++;
	}
	yield* annotateCurrentSpan({
		directory,
		removed
	});
}, catchTag("PlatformError", () => void_));
/** Create the private daily directory and drop expired files. */
const prepareDailyTraceDirectory = fn("Tracing.prepareDailyTraceDirectory")(function* (directory) {
	const fs = yield* FileSystem;
	const runs = (yield* Path$1).join(directory, "runs");
	yield* fs.makeDirectory(runs, {
		recursive: true,
		mode: 448
	});
	yield* fs.chmod(directory, 448);
	yield* pruneTraceDirectory(directory);
	yield* pruneTraceDirectory(runs);
});
const tracerLayerFor = (target) => gen(function* () {
	const path = yield* Path$1;
	switch (target._tag) {
		case "TraceDisabled": return empty$5;
		case "TraceFile": return succeed$2(Tracer, fileTracer(() => target.path));
		case "TraceDaily":
			if (!(yield* prepareDailyTraceDirectory(target.directory).pipe(as(true), catchTag("PlatformError", () => succeed$1(false))))) return empty$5;
			return succeed$2(Tracer, fileTracer((timeMillis) => path.join(target.directory, dailyTraceFileName(timeMillis))));
	}
});
/** The tracing layer over Node's file system. */
const tracingLayer = unwrap$3(gen(function* () {
	const tracer = yield* tracerLayerFor(yield* resolveTraceTarget);
	return merge$2(spanEventLoggerLayer, tracer);
})).pipe(provide$3(nodeFileSystemLayer));
//#endregion
//#region src/model-probe.ts
/**
* Asks the Claude Code CLI which models the account offers.
*
* A short-lived CLI process, separate from the ones that serve model calls,
* is sent one `initialize` control request; its response lists the account's
* models; then its stdin is closed and it exits. Nothing is sent to a model,
* so the probe spends no tokens. The server runs it for `GET /v1/models`,
* never on the path of a model call.
*/
/** How long the CLI may take to start and answer. It answers in under a second. */
const PROBE_TIMEOUT = seconds(10);
/**
* How long the CLI may take to exit once its stdin is closed. Claude Code
* 2.1.332 exits about half a second after it.
*/
const PROBE_EXIT_GRACE = seconds(5);
const INITIALIZE_REQUEST_ID = "pcc-models";
/**
* A print-mode process with no tools, no MCP servers, no settings and no
* transcript: it only has to answer the handshake.
*/
const PROBE_ARGUMENTS = [
	"-p",
	"--input-format",
	"stream-json",
	"--output-format",
	"stream-json",
	"--verbose",
	"--strict-mcp-config",
	"--setting-sources",
	"",
	"--disable-slash-commands",
	"--no-chrome",
	"--tools",
	"",
	"--no-session-persistence"
];
/**
* The probe's child-only environment. Subscription login only, as for every
* launch. `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` is deliberately absent
* here: it turns off feature-flag fetching, and without the flags the CLI
* reports a shorter list (4 models instead of 11 on claude 2.1.292).
*/
const probeEnvironment = () => ({
	CLAUDE_CODE_DISABLE_CLAUDE_MDS: "1",
	CLAUDE_CODE_DISABLE_AUTO_MEMORY: "1",
	ENABLE_CLAUDEAI_MCP_SERVERS: "false",
	DISABLE_AUTOUPDATER: "1",
	...Object.fromEntries(SUBSCRIPTION_OVERRIDE_ENV_VARS.map((name) => [name, void 0])),
	...claudeConfigEnvironment()
});
const decodeInitializeResponse = decodeOption(fromJsonString(Struct({
	type: Literal("control_response"),
	response: Struct({
		request_id: Literal(INITIALIZE_REQUEST_ID),
		subtype: String$2,
		response: optional(Struct({ models: optional(ArraySchema(Struct({
			value: String$2,
			resolvedModel: optional(String$2),
			displayName: optional(String$2),
			supportsEffort: optional(Boolean$1),
			supportsAdaptiveThinking: optional(Boolean$1)
		}))) }))
	})
})));
/**
* The account's models from one stdout line, when that line is the answer
* to the probe's `initialize` request. Every other line is none.
*/
const accountModelsFromLine = (line) => decodeInitializeResponse(line.trim()).pipe(map$9((envelope) => envelope.response.subtype === "success" ? envelope.response.response?.models ?? [] : []));
/** The stdin line that asks the CLI for its handshake data. */
const initializeRequestLine = () => JSON.stringify({
	type: "control_request",
	request_id: INITIALIZE_REQUEST_ID,
	request: { subtype: "initialize" }
}) + "\n";
/**
* Launch a CLI process, ask it for the account's models and end it.
*
* Once the CLI has answered, its stdin is closed and it exits on its own,
* within {@link PROBE_EXIT_GRACE}; only a process still running then is
* killed. The CLI answers from its caches and refreshes them in the
* background, and a process killed as soon as it answered never wrote what
* it fetched, so the next probe answered from the same stale caches. The
* span's `ended` attribute says which way the process went.
*
* @returns The models the CLI reported; empty when it did not answer in
*   time, could not be started, or reported none. Never fails: the caller
*   falls back to the list it already has. The process has ended (or been
*   killed) when this returns.
*/
const requestAccountModels = fn("ModelProbe.requestAccountModels", { root: true })(function* () {
	const spawner = yield* ChildProcessSpawner;
	const outbound = yield* unbounded();
	const models = yield* gen(function* () {
		const handle = yield* spawner.spawn(make$2(claudeCommand(), PROBE_ARGUMENTS, {
			extendEnv: true,
			env: probeEnvironment(),
			stdin: fromQueue(outbound).pipe(encodeText),
			detached: true,
			killSignal: "SIGKILL"
		}));
		yield* offer(outbound, initializeRequestLine());
		const reported = yield* handle.stdout.pipe(decodeText(), splitLines, map$1(accountModelsFromLine), filter(isSome), runHead, map$3(flatten$3), timeoutOption(PROBE_TIMEOUT), map$3(flatten$3));
		if (isNone(reported)) return reported;
		yield* end(outbound);
		const exited = yield* handle.exitCode.pipe(timeoutOption(PROBE_EXIT_GRACE), orElseSucceed(() => none()));
		yield* annotateCurrentSpan({ ended: isSome(exited) ? "exited" : "killed" });
		return reported;
	}).pipe(scoped, orElseSucceed(() => none()), map$3(getOrElse(() => [])));
	yield* annotateCurrentSpan({ models: models.length });
	return models;
});
const probeLayer = merge$2(nodeChildProcessSpawnerLayer, tracingLayer);
/**
* The boundary with the HTTP server: no Effect types. Aborting `signal`
* ends the probe and its process.
*/
const probeAccountModels = (signal) => runPromise(requestAccountModels().pipe(provide$1(probeLayer)), { signal });
//#endregion
//#region src/usage-credits.ts
/** The variable that lets model calls be charged to usage credits. */
const ALLOW_USAGE_CREDITS_ENV = "FX_CLAUDE_CLI_ALLOW_USAGE_CREDITS";
/** True when `FX_CLAUDE_CLI_ALLOW_USAGE_CREDITS` is `1`, `true` or `yes`. */
function usageCreditsAllowed(env) {
	const value = env[ALLOW_USAGE_CREDITS_ENV]?.trim().toLowerCase();
	return value === "1" || value === "true" || value === "yes";
}
/** True when the limit status says the call was charged to usage credits. */
function isChargedToUsageCredits(info) {
	return info.isUsingOverage === true;
}
/** The error the client gets when a call was charged to usage credits. */
function usageCreditsChargeMessage(info) {
	const window = typeof info.rateLimitType === "string" ? `, ${info.rateLimitType}` : "";
	return `Claude billing: this request was charged to Claude usage credits instead of your plan limits (rate limit status ${info.status ?? "unknown"}${window}). fx-claude-cli stopped so further requests are not charged. To stay on plan limits only, turn off usage credits at claude.ai/settings/usage. To allow usage credits, set ${ALLOW_USAGE_CREDITS_ENV}=1.`;
}
/**
* Anthropic's wording when it will not serve a request on plan limits and
* wants it charged to usage credits: the plan limit is used up, or the
* request was classified as third-party app usage.
*/
const USAGE_CREDITS_REJECTION = /third-party apps now draw from your extra usage|out of extra usage|draws? from your usage credits/i;
/**
* An actionable, non-retryable rewrite of an Anthropic usage-credit
* rejection, or undefined for any other error.
*/
function describeUsageCreditsRejection(errorMessage) {
	if (errorMessage.startsWith("Claude billing:")) return void 0;
	if (!USAGE_CREDITS_REJECTION.test(errorMessage)) return void 0;
	return `Claude billing: Anthropic did not accept this request on your Claude plan limits and wants to charge it to usage credits. This happens when your plan limit is used up, or when Anthropic classifies the request as third-party app usage. Original error: ${errorMessage}`;
}
//#endregion
//#region src/api-error.ts
/**
* An episode's failure as the Messages API reports one: an HTTP status, an
* error type the client's retry logic knows, and a message.
*
* The CLI runs with `CLAUDE_CODE_MAX_RETRIES=0`, so an API error reaches its
* `result` as Claude Code words it (`API Error: 529 {...}`); the status and
* the type are passed on, and the client retries or compacts as it would
* against the API. Statuses and types follow
* https://docs.anthropic.com/en/api/errors.
*
* Pure.
*/
const TYPE_OF_STATUS = {
	400: "invalid_request_error",
	401: "authentication_error",
	402: "billing_error",
	403: "permission_error",
	404: "not_found_error",
	413: "request_too_large",
	429: "rate_limit_error",
	500: "api_error",
	504: "timeout_error",
	529: "overloaded_error"
};
const isApiErrorType = (value) => Object.values(TYPE_OF_STATUS).some((type) => type === value);
/** Anthropic's wording of a request larger than the model's context window. */
const OVERFLOW = [/prompt is too long/i, /input length and .?max_tokens.? exceed context limit/i];
/** Claude Code's rendering of an API error: `API Error: 529 {json}` or `API Error: 529 text`. */
const CLI_API_ERROR = /API Error: (\d{3})\s+([\s\S]*)$/;
const decodeErrorBody = decodeUnknownOption(fromJsonString(Struct({ error: Struct({
	type: String$2,
	message: String$2
}) })));
const fromBody = (status, body) => {
	const fallback = TYPE_OF_STATUS[status] ?? "api_error";
	return match$3(decodeErrorBody(body), {
		onNone: () => ({
			status,
			type: fallback,
			message: body.trim(),
			shouldRetry: true
		}),
		onSome: ({ error }) => ({
			status,
			type: isApiErrorType(error.type) ? error.type : fallback,
			message: error.message,
			shouldRetry: true
		})
	});
};
/** The CLI's error `result` text as the API error it reports. */
function apiErrorOfCliResult(text) {
	const billing = describeUsageCreditsRejection(text);
	if (billing !== void 0) return {
		status: 402,
		type: "billing_error",
		message: billing,
		shouldRetry: false
	};
	const match = CLI_API_ERROR.exec(text);
	if (match !== null) return fromBody(Number(match[1]), match[2] ?? "");
	if (OVERFLOW.some((pattern) => pattern.test(text))) return {
		status: 400,
		type: "invalid_request_error",
		message: text,
		shouldRetry: false
	};
	return {
		status: 500,
		type: "api_error",
		message: text,
		shouldRetry: true
	};
}
/** An episode's failure as the API error the client gets. */
function apiErrorOf(error) {
	switch (error._tag) {
		case "CliResultError": return apiErrorOfCliResult(error.message);
		case "UsageCreditsChargeError": return {
			status: 402,
			type: "billing_error",
			message: error.message,
			shouldRetry: false
		};
		case "InactivityTimeout": return {
			status: 504,
			type: "timeout_error",
			message: error.message,
			shouldRetry: true
		};
		case "CliRequirementError": return {
			status: 500,
			type: "api_error",
			message: error.message,
			shouldRetry: false
		};
		case "CliSpawnError":
		case "RuntimeDirectoryError":
		case "ProcessExited":
		case "ProcessGone":
		case "StreamMismatchError":
		case "HistoryImportError": return {
			status: 500,
			type: "api_error",
			message: error.message,
			shouldRetry: true
		};
	}
}
//#endregion
//#region src/cli-requirements.ts
/**
* What this provider requires of the installed Claude Code CLI.
*
* The client owns the prompt, tools and conversation; the CLI must honour the flags
* and environment controls that keep its own memory, skills, settings and
* native tools out of the way, and must host an in-band MCP server. Older
* CLIs are not assumed to.
*/
/**
* Oldest Claude Code version this server runs on: the first whose stdin was
* seen to take a structured history, held user messages (`shouldQuery:
* false`) and replayed assistant messages, in order (read off the wire on
* 2.1.292). A fresh process gets the conversation that way, and a CLI that
* does not know `shouldQuery` would answer each replayed user message with a
* model call. The in-band MCP server and `notifications/tools/list_changed`
* date from 2.1.265.
*/
const MIN_SUPPORTED_CLI_VERSION = "2.1.292";
/** The `major.minor.patch` in `claude --version` output, when there is one. */
const parseCliVersion = (versionOutput) => fromNullOr(/(\d+\.\d+\.\d+)(?=\s|$)/.exec(versionOutput.trim())).pipe(flatMap$4((match) => fromUndefinedOr(match[1])));
/** True when `version` is `floor` or newer. */
const isAtLeast = (version, floor) => {
	const parts = version.split(".").map(Number);
	const floorParts = floor.split(".").map(Number);
	const difference = parts.map((part, index) => part - (floorParts[index] ?? 0)).find((delta) => delta !== 0);
	return difference === void 0 || difference > 0;
};
/** True when `version` is `MIN_SUPPORTED_CLI_VERSION` or newer. */
const isSupportedCliVersion = (version) => isAtLeast(version, MIN_SUPPORTED_CLI_VERSION);
//#endregion
//#region src/errors.ts
/**
* Expected failures of an episode. Each carries the `message` the client
* gets as the API error (`src/api-error.ts`), so it says what failed and
* what to do.
*/
/** The installed CLI or its environment cannot provide what the server needs. */
var CliRequirementError = class extends TaggedError("CliRequirementError") {};
/** The CLI process could not be started. */
var CliSpawnError = class extends TaggedError("CliSpawnError") {};
/** The private runtime directory or a file in it could not be written. */
var RuntimeDirectoryError = class extends TaggedError("RuntimeDirectoryError") {};
/** The CLI process ended; what is left of its inbox has been read. */
var ProcessExited = class extends TaggedError("ProcessExited") {
	get message() {
		const code = match$3(this.exitCode, {
			onNone: () => "no exit code",
			onSome: (exitCode) => `code ${exitCode}`
		});
		const stderr = this.stderrTail.trim();
		return stderr.length > 0 ? `Claude CLI exited with ${code}: ${stderr}` : `Claude CLI exited unexpectedly with ${code}`;
	}
};
/** A message was written to a CLI process that has already ended. */
var ProcessGone = class extends TaggedError("ProcessGone") {};
/**
* A fresh process did not take the conversation as sent: it asked the model
* about a held message, or did not confirm one in time.
*/
var HistoryImportError = class extends TaggedError("HistoryImportError") {};
/** The CLI ended the turn with an error `result`. */
var CliResultError = class extends TaggedError("CliResultError") {};
/**
* A model call was charged to usage credits instead of plan limits, and
* `FX_CLAUDE_CLI_ALLOW_USAGE_CREDITS` is not set.
*/
var UsageCreditsChargeError = class extends TaggedError("UsageCreditsChargeError") {};
/**
* What the CLI streamed of an API message is not what it recorded of the
* same message, so what the client received cannot be trusted; above all a tool
* call's arguments.
*/
var StreamMismatchError = class extends TaggedError("StreamMismatchError") {};
/**
* The CLI wrote nothing to stdout for the idle timeout (five minutes) while
* a request was waiting for it.
*/
var InactivityTimeout = class extends TaggedError("InactivityTimeout") {
	get message() {
		return `Claude CLI stalled: it timed out after ${this.seconds} seconds without output and was stopped. Retry the request.`;
	}
};
//#endregion
//#region src/cli-protocol.ts
/**
* The Claude Code CLI's stream-json wire format: decoding of stdout lines and
* construction of stdin lines.
*
* The format is undocumented and changes between CLI versions, so decoding is
* lenient everywhere: a line that is not JSON, an envelope of an unknown type
* and an envelope whose body no longer matches all degrade to "nothing to do"
* and never fail an episode.
*/
const TokenCount = optional(NullOr(Number$1));
const ClaudeUsage = Struct({
	input_tokens: TokenCount,
	output_tokens: TokenCount,
	cache_read_input_tokens: TokenCount,
	cache_creation_input_tokens: TokenCount,
	/** The cache write split by lifetime; on `message_start` only. */
	cache_creation: optional(NullOr(Struct({ ephemeral_1h_input_tokens: TokenCount }))),
	/** Thinking tokens, a subset of `output_tokens`; on `message_delta`. */
	output_tokens_details: optional(NullOr(Struct({ thinking_tokens: TokenCount })))
});
const ClaudeModelUsage = Struct({
	inputTokens: TokenCount,
	outputTokens: TokenCount,
	cacheReadInputTokens: TokenCount,
	cacheCreationInputTokens: TokenCount
});
const ClaudeApiEvent = Struct({
	type: String$2,
	index: optional(Number$1),
	message: optional(Struct({
		/** The API message id (`msg_…`), on `message_start`. */
		id: optional(String$2),
		usage: optional(NullOr(ClaudeUsage))
	})),
	content_block: optional(Struct({
		type: String$2,
		text: optional(String$2),
		id: optional(String$2),
		name: optional(String$2),
		/** The opaque payload of a `redacted_thinking` block. */
		data: optional(String$2)
	})),
	delta: optional(Struct({
		type: optional(String$2),
		text: optional(String$2),
		partial_json: optional(String$2),
		thinking: optional(String$2),
		signature: optional(String$2),
		stop_reason: optional(NullOr(String$2)),
		/** Why the model stopped, when the API says; a refusal's explanation. */
		stop_details: optional(NullOr(Struct({ explanation: optional(NullOr(String$2)) })))
	})),
	usage: optional(NullOr(ClaudeUsage))
});
const ClaudeResultMessage = Struct({
	type: optional(String$2),
	subtype: optional(String$2),
	is_error: optional(Boolean$1),
	result: optional(NullOr(String$2)),
	error: optional(NullOr(String$2)),
	errors: optional(ArraySchema(Unknown)),
	/** Usage of the MAIN agent for the turn. */
	usage: optional(NullOr(ClaudeUsage)),
	/** Per-model spend for the process so far, sub-agents included. */
	modelUsage: optional(NullOr(Record(String$2, ClaudeModelUsage)))
});
const ClaudeRateLimitInfo = Struct({
	/** `allowed`, `allowed_warning`, `rejected`. */
	status: optional(NullOr(String$2)),
	/** The window the status is about: `five_hour`, `seven_day`, … */
	rateLimitType: optional(NullOr(String$2)),
	/** When the window resets, in Unix seconds. */
	resetsAt: optional(NullOr(Number$1)),
	/** True when the request was charged to usage credits, not plan limits. */
	isUsingOverage: optional(NullOr(Boolean$1)),
	overageStatus: optional(NullOr(String$2)),
	overageDisabledReason: optional(NullOr(String$2)),
	/** How much of each limit window is used, from 0 to 1. */
	unifiedWindows: optional(NullOr(Record(String$2, Struct({
		utilization: optional(NullOr(Number$1)),
		resetsAt: optional(NullOr(Number$1))
	}))))
});
const ClaudeAssistantBlock = Struct({
	type: String$2,
	text: optional(String$2),
	id: optional(String$2),
	name: optional(String$2),
	input: optional(Unknown)
});
const JsonRpcId = Union([String$2, Number$1]);
const McpMessage = Struct({
	id: optional(JsonRpcId),
	method: optional(String$2),
	params: optional(Unknown)
});
const ToolPermissionRequestBody = Struct({
	request_id: String$2,
	request: Struct({
		subtype: Literal("can_use_tool"),
		tool_name: String$2,
		input: optional(Record(String$2, Unknown))
	})
});
const McpRequestBody = Struct({
	request_id: String$2,
	request: Struct({
		subtype: Literal("mcp_message"),
		server_name: String$2,
		message: McpMessage
	})
});
const ControlResponseBody = Struct({ response: Struct({
	subtype: String$2,
	request_id: String$2
}) });
const Envelope = Struct({ type: String$2 });
const StreamEventBody = Struct({ event: ClaudeApiEvent });
const AssistantBody = Struct({ message: Struct({
	id: optional(String$2),
	content: ArraySchema(ClaudeAssistantBlock)
}) });
const RateLimitBody = Struct({ rate_limit_info: ClaudeRateLimitInfo });
const decodeJson = decodeOption(fromJsonString(Unknown));
const decodeEnvelope = decodeUnknownOption(Envelope);
const decodeStreamEvent = decodeUnknownOption(StreamEventBody);
const decodeResult = decodeUnknownOption(ClaudeResultMessage);
const decodeAssistant = decodeUnknownOption(AssistantBody);
const decodeRateLimit = decodeUnknownOption(RateLimitBody);
const decodeToolPermissionRequest = decodeUnknownOption(ToolPermissionRequestBody);
const decodeMcpRequest = decodeUnknownOption(McpRequestBody);
const decodeControlResponse = decodeUnknownOption(ControlResponseBody);
const decodeEnvelopeBody = (type, json) => {
	switch (type) {
		case "stream_event": return map$9(decodeStreamEvent(json), ({ event }) => ({
			_tag: "StreamEvent",
			event
		}));
		case "result": return map$9(decodeResult(json), (result) => ({
			_tag: "Result",
			result
		}));
		case "assistant": return map$9(decodeAssistant(json), ({ message }) => ({
			_tag: "AssistantMessage",
			id: fromUndefinedOr(message.id),
			content: message.content
		}));
		case "rate_limit_event": return map$9(decodeRateLimit(json), (body) => ({
			_tag: "RateLimit",
			info: body.rate_limit_info
		}));
		case "control_request": return orElse(map$9(decodeToolPermissionRequest(json), (body) => ({
			_tag: "ToolPermissionRequest",
			requestId: body.request_id,
			toolName: body.request.tool_name,
			input: body.request.input ?? {}
		})), () => map$9(decodeMcpRequest(json), (body) => ({
			_tag: "McpRequest",
			requestId: body.request_id,
			serverName: body.request.server_name,
			message: body.request.message
		})));
		case "control_response": return map$9(decodeControlResponse(json), (body) => ({
			_tag: "ControlResponse",
			requestId: body.response.request_id,
			success: body.response.subtype === "success"
		}));
		default: return none();
	}
};
/**
* Decode one stdout line. None for anything that is not a JSON envelope (the
* CLI prints debug lines); an envelope that is unknown or malformed decodes
* to `Other` so it still counts as output.
*/
const decodeCliLine = (line) => {
	const trimmed = line.trim();
	if (!trimmed.startsWith("{")) return none();
	return decodeJson(trimmed).pipe(flatMap$4((json) => map$9(decodeEnvelope(json), ({ type }) => getOrElse(decodeEnvelopeBody(type, json), () => ({
		_tag: "Other",
		type
	})))));
};
/** The label a wire message is counted under in traces. */
const cliMessageLabel = (message) => {
	switch (message._tag) {
		case "StreamEvent": return "stream_event";
		case "Result": return "result";
		case "ToolPermissionRequest":
		case "McpRequest": return "control_request";
		case "ControlResponse": return "control_response";
		case "AssistantMessage": return "assistant";
		case "RateLimit": return "rate_limit_event";
		case "Other": return message.type;
	}
};
const decodeMcpToolCallParams = decodeUnknownOption(Struct({
	name: String$2,
	_meta: optional(Struct({ "claudecode/toolUseId": optional(String$2) }))
}));
/** Read a `tools/call` request's params. Arguments stay with the streamed `tool_use`. */
const decodeMcpToolCall = (params) => map$9(decodeMcpToolCallParams(params), (decoded) => ({
	name: decoded.name,
	toolUseId: fromUndefinedOr(decoded._meta?.["claudecode/toolUseId"])
}));
const decodeMcpCancelledParams = decodeUnknownOption(Struct({ requestId: JsonRpcId }));
/** The request id a `notifications/cancelled` abandons. */
const decodeMcpCancelledRequestId = (params) => map$9(decodeMcpCancelledParams(params), (decoded) => decoded.requestId);
const line = (value) => JSON.stringify(value) + "\n";
/**
* A user message. By default it starts a turn. With `hold` it is added to
* the CLI's conversation without asking the model (`shouldQuery: false`),
* and the CLI answers with an empty `result`: how a history is replayed.
*/
const userMessageLine = (content, options = {}) => line({
	type: "user",
	message: {
		role: "user",
		content
	},
	...options.hold === true ? { shouldQuery: false } : {}
});
/**
* An assistant message of a replayed history. The CLI appends it to its
* conversation as it is and answers nothing. `modelId` must be the model the
* process runs: the CLI removes thinking blocks from an assistant message
* that names another model, or none.
*/
const assistantReplayLine = (modelId, content) => line({
	type: "assistant",
	message: {
		role: "assistant",
		model: modelId,
		content
	}
});
/**
* A control request of ours. `interrupt` ends the running turn the way Esc
* does; the turn then ends with an `error_during_execution` result.
*/
const controlRequestLine = (requestId, request) => line({
	type: "control_request",
	request_id: requestId,
	request
});
/**
* The answer to a tool permission request. Claude Code 2.x nests
* `request_id` inside `response`, and an allow must echo the tool input.
*/
const toolPermissionResponseLine = (requestId, decision) => line({
	type: "control_response",
	response: {
		subtype: "success",
		request_id: requestId,
		response: decision
	}
});
/** The answer to an in-band MCP request. */
const mcpResponseLine = (requestId, response) => line({
	type: "control_response",
	response: {
		subtype: "success",
		request_id: requestId,
		response: { mcp_response: response }
	}
});
/**
* A notification from the in-band MCP server to the CLI's MCP client. It
* travels the other way round from everything else the server sends: as a
* control request of ours, which the CLI acknowledges with a control response.
*/
const mcpServerNotificationLine = (requestId, serverName, method) => line({
	type: "control_request",
	request_id: requestId,
	request: {
		subtype: "mcp_message",
		server_name: serverName,
		message: {
			jsonrpc: "2.0",
			method
		}
	}
});
/**
* The acknowledgement of an in-band MCP notification. The CLI's control
* channel wants a response for every request, so a notification gets an
* empty result.
*/
const mcpNotificationAckLine = (requestId) => mcpResponseLine(requestId, {
	jsonrpc: "2.0",
	id: 0,
	result: {}
});
//#endregion
//#region src/cli-tool-result.ts
/**
* The longest result text the CLI hands the model as it is, in UTF-16 code
* units: the most `_meta["anthropic/maxResultSizeChars"]` may ask for. Every
* client tool asks for it (`mcpToolDefinitions`).
*/
const MCP_MAX_RESULT_SIZE_CHARS = 5e5;
/** The longest error the CLI hands the model as it is: 10,000 plus 1,024 of slack. */
const CLI_MAX_TOOL_ERROR_CHARS = 11024;
/** What the CLI sends for an error with no text. */
const CLI_EMPTY_TOOL_ERROR_TEXT = "Command failed with no output";
/** What the CLI sends for a result with no content. */
const cliEmptyToolResultText = (claudeName) => `(${claudeName} completed with no output)`;
/** A result's blocks, a string read as one text block, with empty text left out. */
const resultBlocks = (result) => {
	const content = result.content ?? [];
	return (typeof content === "string" ? [{
		type: "text",
		text: content
	}] : content).filter((block) => block.type !== "text" || block.text.length > 0);
};
const texts = (result) => resultBlocks(result).flatMap((block) => block.type === "text" ? [block.text] : []);
/** An error's text as the CLI renders it: joined by newlines and trimmed. */
const errorText = (result) => texts(result).join("\n").trim();
/**
* True when the CLI hands this result to the model as it is, false when it
* would shorten it or swap it for a file, or when an MCP result cannot carry
* it. Only results it takes whole are answered on a held call.
*/
const cliTakesToolResultWhole = (result) => {
	if (result.is_error === true) return errorText(result).length <= CLI_MAX_TOOL_ERROR_CHARS;
	const blocks = resultBlocks(result);
	if (blocks.some((block) => block.type === "image" && block.source.type === "url")) return false;
	if (blocks.some((block) => block.type === "image")) return true;
	return texts(result).reduce((sum, text) => sum + text.length, 0) <= MCP_MAX_RESULT_SIZE_CHARS;
};
const mcpContentBlock = (block) => {
	if (block.type === "text") return [{
		type: "text",
		text: block.text
	}];
	if (block.source.type === "url") return [];
	return [{
		type: "image",
		data: block.source.data,
		mimeType: block.source.media_type
	}];
};
/**
* The client's complete tool result, errors and images included, as the
* answer to a held `tools/call`. Empty text is left out, as the import
* leaves it out; with nothing left, one empty text block makes the CLI send
* its "no output" text. Only a result `cliTakesToolResultWhole` accepts is
* handed over this way.
*/
const mcpToolResultOf = (result) => {
	const content = resultBlocks(result).flatMap(mcpContentBlock);
	return {
		content: content.length > 0 ? content : [{
			type: "text",
			text: ""
		}],
		isError: result.is_error === true
	};
};
/**
* The `tool_result` block the CLI sends the model for this result after a
* held call answered with `mcpToolResultOf`, for an import to send the same
* bytes. For a result `cliTakesToolResultWhole` refuses it is the whole
* result, which only an import can deliver.
*
* @param claudeName - The tool's name as the model called it, for the "no output" text.
*/
function cliToolResult(result, claudeName) {
	if (result.is_error === true) {
		const text = errorText(result);
		return {
			type: "tool_result",
			content: text.length > 0 ? text : CLI_EMPTY_TOOL_ERROR_TEXT,
			is_error: true,
			tool_use_id: result.tool_use_id
		};
	}
	const content = resultBlocks(result);
	return {
		tool_use_id: result.tool_use_id,
		type: "tool_result",
		content: content.length > 0 ? content : cliEmptyToolResultText(claudeName)
	};
}
//#endregion
//#region src/tool-mapping.ts
/**
* Naming of the client's tools on the Claude CLI side.
*
* Every tool the model can call is one of the client's, advertised to the CLI through
* the in-band MCP server named `custom-tools`. The CLI prefixes MCP tool
* names with the server name, so the client's `shell` reaches the model as
* `mcp__custom-tools__shell`. Argument schemas pass through unchanged.
*
* The Anthropic API accepts tool names of `^[a-zA-Z0-9_-]{1,64}$`, prefix
* included, and the CLI silently turns every other character of an MCP tool
* name into `_` (Claude Code 2.1.299). A client's name that would not survive that
* as it is (`deploy.prod`, or longer than the prefix leaves room for) is sent
* under a stable alias derived from it, and the model's calls are mapped back
* to the client's name. The client's own names never change.
*
* Pure apart from hashing.
*/
/** MCP prefix the CLI puts on every client tool name. */
const CUSTOM_TOOLS_MCP_PREFIX = "mcp__custom-tools__";
/** Longest MCP-side name that still fits under the prefix. */
const MCP_TOOL_NAME_LIMIT = 45;
const MCP_TOOL_NAME = /^[a-zA-Z0-9_-]+$/;
/** Hex digits of the client's name's SHA-256 kept in an alias. */
const ALIAS_HASH_LENGTH = 8;
/** True when the CLI and the API take the client's tool name as it is. */
const isWireSafeToolName = (name) => name.length > 0 && name.length <= MCP_TOOL_NAME_LIMIT && MCP_TOOL_NAME.test(name);
/**
* The name a client tool has on the in-band MCP server: its own when it is
* safe, otherwise `<sanitized stem>_<hash>`. Depends only on the name, so tools
* and history map the same way in every request and process.
*/
const mcpToolName = (name) => {
	if (isWireSafeToolName(name)) return name;
	const hash = createHash("sha256").update(name).digest("hex").slice(0, ALIAS_HASH_LENGTH);
	return `${name.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 36) || "tool"}_${hash}`;
};
/** The name the model sees for a client tool. */
const claudeToolName = (name) => `${CUSTOM_TOOLS_MCP_PREFIX}${mcpToolName(name)}`;
/**
* True for a tool the CLI must hand to the client for execution, i.e. one of
* the client's tools as the model names it (`mcp__custom-tools__<name>`).
*/
function isHandoffClaudeTool(claudeToolName) {
	return claudeToolName.startsWith(CUSTOM_TOOLS_MCP_PREFIX);
}
/** The MCP-side name of a model-side name; other names pass through. */
const mcpToolNameOfClaudeTool = (claudeToolName) => claudeToolName.startsWith("mcp__custom-tools__") ? claudeToolName.slice(19) : claudeToolName;
/**
* The reverse of `claudeToolName` over the client's tools: an alias of one
* of them becomes its own name; any other name only loses the MCP prefix.
*/
function createToolNameMap(clientNames) {
	const toClient = /* @__PURE__ */ new Map();
	for (const name of clientNames) {
		const alias = mcpToolName(name);
		if (!toClient.has(alias) || alias === name) toClient.set(alias, name);
	}
	return (claudeName) => {
		const mcpName = mcpToolNameOfClaudeTool(claudeName);
		return toClient.get(mcpName) ?? mcpName;
	};
}
//#endregion
//#region src/mcp-inband.ts
/**
* The in-band MCP server that advertises the client's tools to the Claude CLI.
*
* The CLI is launched with an `"type": "sdk"` MCP server named
* `custom-tools`. It has no process and no socket: the CLI's MCP client
* sends each JSON-RPC message as a `control_request` on stdout and reads the
* answer from stdin. This module is the server's protocol, as pure functions;
* `src/claude-process.ts` owns the conversation and holds a `tools/call`
* open until the client has run the tool.
*/
/** Name of the in-band server; the CLI prefixes tool names with it. */
const INBAND_MCP_SERVER_NAME = "custom-tools";
/** The `--mcp-config` value that declares the in-band server. */
const INBAND_MCP_CONFIG_JSON = JSON.stringify({ mcpServers: { [INBAND_MCP_SERVER_NAME]: {
	type: "sdk",
	name: INBAND_MCP_SERVER_NAME
} } });
const MCP_PROTOCOL_VERSION = "2024-11-05";
const JSON_RPC_METHOD_NOT_FOUND = -32601;
/**
* The client's tools for the request, with argument schemas unchanged, under names
* the CLI and the API take as they are. A second tool of the same name is
* left out: the model could not tell them apart.
*/
const mcpToolDefinitions = (tools) => tools.filter((tool, index) => tools.findIndex((other) => other.name === tool.name) === index).map((tool) => ({
	name: mcpToolName(tool.name),
	description: tool.description,
	inputSchema: tool.inputSchema,
	_meta: { "anthropic/maxResultSizeChars": MCP_MAX_RESULT_SIZE_CHARS }
}));
/** An error result carrying one line of text for the model. */
const mcpToolErrorResult = (message) => ({
	content: [{
		type: "text",
		text: message
	}],
	isError: true
});
/** Decide the server's reaction to one MCP message. */
const mcpServerAction = (message, tools) => {
	if (message.method === "notifications/cancelled") return match$3(decodeMcpCancelledRequestId(message.params), {
		onNone: () => ({ _tag: "Acknowledge" }),
		onSome: (id) => ({
			_tag: "CancelCall",
			id
		})
	});
	if (message.id === void 0) return { _tag: "Acknowledge" };
	const id = message.id;
	switch (message.method) {
		case "initialize": return {
			_tag: "Respond",
			response: {
				jsonrpc: "2.0",
				id,
				result: {
					protocolVersion: MCP_PROTOCOL_VERSION,
					capabilities: { tools: { listChanged: true } },
					serverInfo: {
						name: INBAND_MCP_SERVER_NAME,
						version: "1.0.0"
					}
				}
			}
		};
		case "tools/list": return {
			_tag: "ListTools",
			response: {
				jsonrpc: "2.0",
				id,
				result: { tools }
			}
		};
		case "tools/call": return {
			_tag: "CallTool",
			id,
			call: decodeMcpToolCall(message.params)
		};
		default: return {
			_tag: "Respond",
			response: {
				jsonrpc: "2.0",
				id,
				error: {
					code: JSON_RPC_METHOD_NOT_FOUND,
					message: `Method not supported: ${message.method ?? "(none)"}`
				}
			}
		};
	}
};
/** The JSON-RPC answer to a `tools/call`. */
const mcpToolCallResponse = (id, result) => ({
	jsonrpc: "2.0",
	id,
	result: result.isError ? {
		content: result.content,
		isError: true
	} : { content: result.content }
});
//#endregion
//#region src/provider-config.ts
/**
* The provider's configuration, read once when a runtime builds.
*
* Users have four settings (see `provider-env.ts`): the executable, its
* config directory, usage credits and tracing. This service holds the rest:
* fixed values, plus the relay and wire-trace switches kept for debugging.
* Scenarios and benchmarks change the fixed values by providing their own
* `ProviderConfig` (`providerLayerWith`), never through the environment.
*
* Reading is lenient: a value that does not parse is the default. Building
* this service never fails.
*/
/** Provides the provider configuration. */
var ProviderConfig = class extends Service()("fx-claude-cli/ProviderConfig") {};
/** Five minutes, the longest an episode waits on a silent CLI. */
const DEFAULT_INACTIVITY_TIMEOUT = minutes(5);
/**
* One hour: Claude Code writes its prompt cache with a one-hour lifetime. A
* process parked for less throws away a warm process that would have been
* reused; the relay makes a fresh one cheap, not free (launch and import).
*/
const KEEPALIVE = hours(1);
const MAX_PARKED = 4;
const HANDOFF_WAIT = minutes(30);
/** One hour: tool calls block in the CLI's MCP client while the client runs the tool. */
const MCP_TOOL_TIMEOUT_MILLIS = "3600000";
/** An environment variable as text; unset, empty and unreadable are all none. */
const envText = (name) => option(String$1(name)).pipe(orElseSucceed(() => none()), map$3(map$9((value) => value.trim())), map$3(filter$1((value) => value.length > 0)));
const TRUTHY_FLAG_VALUES = /* @__PURE__ */ new Set([
	"1",
	"true",
	"yes"
]);
const envFlag = (name) => envText(name).pipe(map$3(exists((v) => TRUTHY_FLAG_VALUES.has(v.toLowerCase()))));
const traceWireDetail = envText("FX_CLAUDE_CLI_TRACE_WIRE").pipe(map$3((text) => {
	const value = getOrElse(text, () => "").toLowerCase();
	if (value === "raw") return "raw";
	return TRUTHY_FLAG_VALUES.has(value) ? "events" : "counts";
}));
const relay = envText("FX_CLAUDE_CLI_RELAY").pipe(map$3((text) => {
	const value = getOrElse(text, () => "rewrite").toLowerCase();
	if (value === "shadow") return "shadow";
	return value === "off" || value === "0" || value === "false" ? "off" : "rewrite";
}));
/** Provides the provider configuration read from the process environment. */
const providerConfigLayer = effect(ProviderConfig, gen(function* () {
	const simple = yield* envFlag("CLAUDE_CODE_SIMPLE");
	const safe = yield* envFlag("CLAUDE_CODE_SAFE_MODE");
	return ProviderConfig.of({
		inactivityTimeout: DEFAULT_INACTIVITY_TIMEOUT,
		keepalive: some(KEEPALIVE),
		maxParked: MAX_PARKED,
		handoffWait: HANDOFF_WAIT,
		mcpToolTimeoutMillis: MCP_TOOL_TIMEOUT_MILLIS,
		restrictedMode: simple || safe,
		traceWireDetail: yield* traceWireDetail,
		relay: yield* relay,
		relayDump: yield* envText("FX_CLAUDE_CLI_RELAY_DUMP")
	});
}));
//#endregion
//#region src/thinking-config.ts
/**
* The budget of each effort rung, for a request that names an effort and no
* budget; `minimum` is the least the API accepts. `xhigh` and `max` take
* `high`'s budget: they are efforts of adaptive models, which read no budget.
*/
const THINKING_BUDGETS = {
	minimum: 1024,
	low: 2048,
	medium: 8192,
	high: 16384
};
/** CLI flags for a spawn that should start with `thinking`. */
function thinkingSpawnArgs(thinking) {
	switch (thinking.kind) {
		case "disabled": return ["--thinking", "disabled"];
		case "enabled": return [
			"--max-thinking-tokens",
			String(thinking.budgetTokens),
			"--effort",
			thinking.effort,
			"--thinking-display",
			thinking.display
		];
	}
}
/** True when both run the model the same way. */
function sameThinking(a, b) {
	if (a.kind !== b.kind) return false;
	if (a.kind !== "enabled" || b.kind !== "enabled") return true;
	return a.budgetTokens === b.budgetTokens && a.effort === b.effort && a.display === b.display;
}
/**
* Control requests that move a live process from `applied` to `desired`, in
* order.
*
* `max_thinking_tokens` is always sent as a number: on 2.1.263 an omitted
* value resets the budget to the spawn default, on 2.1.283 it leaves it as
* is. The display rides on every re-enable because a process spawned with
* thinking disabled has no display of its own to fall back to.
*/
function thinkingControls(applied, desired) {
	if (sameThinking(applied, desired)) return [];
	if (desired.kind === "disabled") return [{
		subtype: "set_max_thinking_tokens",
		max_thinking_tokens: 0
	}];
	const controls = [];
	const wasEnabled = applied.kind === "enabled";
	if (!wasEnabled || applied.budgetTokens !== desired.budgetTokens || applied.display !== desired.display) controls.push({
		subtype: "set_max_thinking_tokens",
		max_thinking_tokens: desired.budgetTokens,
		thinking_display: desired.display
	});
	if (!wasEnabled || applied.effort !== desired.effort) controls.push({
		subtype: "apply_flag_settings",
		settings: { effortLevel: desired.effort }
	});
	return controls;
}
//#endregion
//#region src/claude-cli.ts
/**
* Launching the Claude Code CLI so that the client owns the prompt and the tools.
*
* Every launch replaces Claude Code's system prompt with the client's, disables the
* native tools, session persistence and every user/project setting source,
* and advertises the client's tools through the in-band MCP server. Subscription
* OAuth is kept: `--bare` is never used, and the variables that would move
* the CLI off the subscription login are removed from its environment.
*/
/** How long `claude --version` and `claude auth status` may take. */
const CLI_PROBE_TIMEOUT = seconds(5);
/** Provides the Claude Code CLI launcher. */
var ClaudeCli = class extends Service()("fx-claude-cli/ClaudeCli") {};
const notInstalled = new CliRequirementError({
	reason: "NotInstalled",
	message: "Claude Code CLI not found. Install it: npm install -g @anthropic-ai/claude-code\nThen authenticate by running `claude` and using `/login`."
});
const decodeAuthStatus = decodeOption(fromJsonString(Struct({ loggedIn: Boolean$1 })));
/** The launch flags. The client's prompt and the session id are the only variable values. */
const launchArguments = (launch) => [
	"-p",
	"--input-format",
	"stream-json",
	"--output-format",
	"stream-json",
	"--verbose",
	"--include-partial-messages",
	"--model",
	launch.modelId,
	"--permission-prompt-tool",
	"stdio",
	"--permission-mode",
	"default",
	"--strict-mcp-config",
	"--setting-sources",
	"",
	"--disable-slash-commands",
	"--no-chrome",
	"--tools",
	"",
	"--session-id",
	launch.cliSessionId,
	"--no-session-persistence",
	"--system-prompt-file",
	launch.systemPromptFile,
	...thinkingSpawnArgs(launch.thinking),
	"--mcp-config",
	INBAND_MCP_CONFIG_JSON
];
/** No limit, in effect, on what the CLI hands the model of a client tool result. */
const MAX_MCP_OUTPUT_TOKENS = "999999999";
/**
* Child-only environment: what Claude Code must not do on its own. The names
* are Claude Code's documented ones (code.claude.com/docs/en/env-vars) and
* were checked on the wire against claude 2.1.292.
*/
const launchEnvironment = (mcpToolTimeoutMillis) => ({
	CLAUDE_CODE_DISABLE_CLAUDE_MDS: "1",
	CLAUDE_CODE_DISABLE_AUTO_MEMORY: "1",
	ENABLE_CLAUDEAI_MCP_SERVERS: "false",
	DISABLE_AUTO_COMPACT: "1",
	DISABLE_COMPACT: "1",
	CLAUDE_CODE_MAX_RETRIES: "0",
	CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
	ENABLE_TOOL_SEARCH: "false",
	CLAUDE_CODE_TOTAL_TOKENS_REMINDER: "off",
	CLAUDE_CODE_SILENT_TURN_REMINDER: "0",
	MAX_MCP_OUTPUT_TOKENS,
	MCP_TOOL_TIMEOUT: mcpToolTimeoutMillis,
	...Object.fromEntries(SUBSCRIPTION_OVERRIDE_ENV_VARS.map((name) => [name, void 0])),
	CLAUDE_CODE_RETRY_WATCHDOG: void 0,
	CLAUDE_CODE_EXTRA_BODY: void 0,
	DISABLE_TELEMETRY: "1",
	DISABLE_ERROR_REPORTING: "1",
	...claudeConfigEnvironment()
});
/** Provides the CLI launcher without selecting a spawner or configuration. */
const claudeCliLayerWithoutDependencies = effect(ClaudeCli, gen(function* () {
	const spawner = yield* ChildProcessSpawner;
	const config = yield* ProviderConfig;
	const knownVersion = yield* make$4(none());
	const authChecked = yield* make$4(false);
	const serviceScope = yield* scope;
	const probe = (args) => spawner.string(make$2(claudeCommand(), args, {
		extendEnv: true,
		env: claudeConfigEnvironment(),
		stdin: "ignore",
		detached: false,
		killSignal: "SIGKILL"
	})).pipe(timeoutOption(CLI_PROBE_TIMEOUT));
	/** The installed version, asked once per runtime and only cached once known. */
	const supportedVersion = fn("ClaudeCli.checkVersion")(function* () {
		const known = yield* get(knownVersion);
		if (isSome(known)) return known.value;
		const output = yield* probe(["--version"]).pipe(catchTag("PlatformError", () => fail$2(notInstalled)));
		const version = flatMap$4(output, parseCliVersion);
		yield* annotateCurrentSpan({ version: getOrElse(version, () => "unknown") });
		if (isNone(version) || !isSupportedCliVersion(version.value)) return yield* new CliRequirementError({
			reason: "VersionTooOld",
			message: `fx-claude-cli requires Claude Code ${MIN_SUPPORTED_CLI_VERSION}+ (found ${getOrElse(version, () => "an unrecognized version")}). Update Claude Code.`
		});
		yield* set(knownVersion, version);
		return version.value;
	});
	/**
	* Record whether the CLI is logged in. Advisory only: an unauthenticated
	* CLI reports the problem itself in the turn's result.
	*/
	const checkAuth = fn("ClaudeCli.checkAuth")(function* () {
		const loggedIn = (yield* probe(["auth", "status"]).pipe(catchTag("PlatformError", () => succeed$1(none())))).pipe(flatMap$4((text) => decodeAuthStatus(text.trim())), map$9((status) => status.loggedIn));
		yield* annotateCurrentSpan({ loggedIn: getOrElse(loggedIn, () => "unknown") });
		if (contains(loggedIn, false)) yield* logWarning("Claude CLI is not authenticated. Run `claude` and use `/login`.");
	});
	return ClaudeCli.of({
		version: get(knownVersion),
		spawn: fn("ClaudeCli.spawn")(function* (launch) {
			const version = yield* supportedVersion();
			if (config.restrictedMode) return yield* new CliRequirementError({
				reason: "RestrictedMode",
				message: "Unset CLAUDE_CODE_SIMPLE/CLAUDE_CODE_SAFE_MODE: fx-claude-cli requires subscription authentication and the in-band MCP tool server."
			});
			if (!(yield* getAndSet(authChecked, true))) yield* forkIn(checkAuth(), serviceScope);
			const args = launchArguments(launch);
			const handle = yield* spawner.spawn(make$2(claudeCommand(), args, {
				cwd: launch.cwd,
				extendEnv: true,
				env: {
					...launchEnvironment(config.mcpToolTimeoutMillis),
					...match$3(launch.baseUrl, {
						onNone: () => ({}),
						onSome: (url) => ({ ANTHROPIC_BASE_URL: url })
					})
				},
				stdin: launch.stdin,
				detached: false,
				killSignal: "SIGKILL"
			})).pipe(catchTag("PlatformError", (error) => fail$2(error.reason._tag === "NotFound" ? notInstalled : new CliSpawnError({ message: `The Claude CLI could not be started: ${error.message}` }))));
			yield* annotateCurrentSpan({
				pid: handle.pid,
				version,
				model: launch.modelId,
				cliSession: launch.cliSessionId,
				thinking: launch.thinking.kind,
				relay: isSome(launch.baseUrl),
				flags: args.filter((arg) => arg.startsWith("-")).join(" ")
			});
			return handle;
		})
	});
}));
/** Provides the CLI launcher over Node's spawner and the process environment. */
const claudeCliLayer = claudeCliLayerWithoutDependencies.pipe(provide$3(mergeAll(nodeChildProcessSpawnerLayer, providerConfigLayer)));
//#endregion
//#region src/relay-rewrite.ts
/**
* The turn relay's request rewrites (`FX_CLAUDE_CLI_RELAY=rewrite`).
*
* One rewrite so far: the CLI's session context. Claude Code attaches two
* reminders, the session context ("As you answer the user's questions…",
* with the account's email) and the date, to the first user message it
* sends the model. In a process whose first turn is the client's first message that
* is message 0, and it stays there for the life of the process. In a process
* that took the conversation as an import, it is the last message instead, so
* every fresh process puts them somewhere else, the request differs from
* the one before from that message on, and the prompt cache is missed.
*
* `canonicalSessionContext` moves them back to where a first turn puts them,
* byte for byte as Claude Code 2.1.299 writes it:
*
*   first turn, message 0:  [env, model, context, date + "\n", prompt]
*   import, message 0:      [env, model + "\n", prompt]
*   import, last message:   [..., X + "\n", context + "\n", date]   (a tool result)
*                           [context, date + "\n", text, ...]        (user text)
*                           "X\n\n" + context + "\n\n" + date        (a tool result whose
*                                                                content is a string, 2.1.332)
*
* Anything it does not recognize exactly is sent as it came.
*
* Pure: the relay calls it with the request body as text.
*/
const REMINDER_PREFIX = "<system-reminder>\n";
const CONTEXT_PREFIX = `${REMINDER_PREFIX}As you answer the user's questions, you can use the following context:\n`;
const DATE_PREFIX = `${REMINDER_PREFIX}Today's date is `;
const isObject = (value) => typeof value === "object" && value !== null && !Array.isArray(value);
const textOf = (block) => isObject(block) && block["type"] === "text" && typeof block["text"] === "string" ? block["text"] : void 0;
const isReminder = (block) => textOf(block)?.startsWith(REMINDER_PREFIX) === true;
const isContext = (block) => textOf(block)?.startsWith(CONTEXT_PREFIX) === true;
const isDate = (block) => textOf(block)?.startsWith(DATE_PREFIX) === true;
const withoutOneNewline = (text) => text.endsWith("\n") ? text.slice(0, -1) : void 0;
const findContext = (messages) => {
	for (const message of messages.slice(1)) {
		if (!isObject(message) || message["role"] !== "user") continue;
		const content = message["content"];
		if (!Array.isArray(content)) continue;
		const start = content.findIndex(isContext);
		if (start >= 0) return {
			blocks: content,
			messageContent: content,
			start
		};
		for (const block of content) {
			if (!isObject(block) || block["type"] !== "tool_result") continue;
			const inner = block["content"];
			if (!Array.isArray(inner)) continue;
			const nested = inner.findIndex(isContext);
			if (nested >= 0) return {
				blocks: inner,
				messageContent: content,
				start: nested
			};
		}
	}
};
/** What joins the reminders to a tool result whose content is a string. */
const STRING_RESULT_JOIN = "\n\n";
const REMINDER_SUFFIX = "</system-reminder>";
/**
* The reminders appended to a tool result of `message` whose content is a
* string, as an error's is (`cliToolResult` in `src/cli-tool-result.ts`).
* Claude Code 2.1.332 joins them to its text with a blank line:
*
*   plain layout:   "X\n\n" + context + "\n\n" + date
*   system layout:  "X\n\n" + context              (the date follows as a system message)
*
* @returns Where they are; none when no tool result of the message holds
*   them; `unrecognized` when what follows the context is not one date.
*/
const contextInStringResult = (message) => {
	if (!isObject(message) || message["role"] !== "user") return void 0;
	const content = message["content"];
	if (!Array.isArray(content)) return void 0;
	for (const result of content) {
		if (!isObject(result) || result["type"] !== "tool_result") continue;
		const text = result["content"];
		if (typeof text !== "string") continue;
		const start = text.lastIndexOf(`${STRING_RESULT_JOIN}${CONTEXT_PREFIX}`);
		if (start < 0) continue;
		const tail = text.slice(start + 2);
		const dateAt = tail.indexOf(`${STRING_RESULT_JOIN}${DATE_PREFIX}`);
		const context = dateAt < 0 ? tail : tail.slice(0, dateAt);
		const date = dateAt < 0 ? void 0 : tail.slice(dateAt + 2);
		const oneReminder = (reminder) => reminder.endsWith(REMINDER_SUFFIX) && !reminder.includes(`${REMINDER_SUFFIX}${STRING_RESULT_JOIN}`);
		if (!oneReminder(context) || date !== void 0 && !oneReminder(date)) return "unrecognized";
		return {
			result,
			restored: text.slice(0, start),
			context,
			date
		};
	}
};
const SYSTEM_DATE_PREFIX = "Today's date is ";
/** The text of a message's content, whether a string or one text block. */
const soleText = (message) => {
	if (!isObject(message)) return void 0;
	const content = message["content"];
	if (typeof content === "string") return content;
	return Array.isArray(content) && content.length === 1 ? textOf(content[0]) : void 0;
};
/**
* The same move for models that take system messages mid conversation, for
* which Claude Code 2.1.299 lays the context out differently: the
* environment is a system message after message 0, and the date joins it.
*
*   first turn:  m0 [context, prompt]  m1 system "env\n\nToday's date is D."
*   import:      m0 [prompt]           m1 system "env"
*                ... user [context, text]  system "Today's date is D."
*                ... user [tool_result [X + "\n", context]]  system "Today's date is D."
*                ... user [tool_result, ..., text, context]  system "Today's date is D."
*                ... user [tool_result "X\n\n" + context]  system "Today's date is D."
*
* The last form is Claude Code 2.1.312's for tool results followed by a user
* message (the client's steering messages, or a prompt after an abort), which the
* API merges into one: the context is appended after the user's text. The
* string form is 2.1.332's for a tool result whose content is a string, as
* an error's is.
*
* @returns The rewritten request, `unchanged` with nothing to move, or
*   undefined for a layout it does not know.
*/
const systemLayoutSessionContext = (request, messages, head) => {
	const environment = messages[1];
	const environmentText = soleText(environment);
	if (!isObject(environment) || environmentText === void 0) return void 0;
	let at = -1;
	let take;
	for (const [index, message] of messages.entries()) {
		if (index < 2 || !isObject(message) || message["role"] !== "user") continue;
		const content = message["content"];
		if (!Array.isArray(content)) continue;
		if (isContext(content[0]) && content.length >= 2) {
			at = index;
			take = () => content.shift();
			break;
		}
		const lastIndex = content.length - 1;
		if (lastIndex >= 2 && isContext(content[lastIndex]) && textOf(content[lastIndex - 1]) !== void 0 && !isReminder(content[lastIndex - 1]) && content.some((block) => isObject(block) && block["type"] === "tool_result")) {
			at = index;
			take = () => content.pop();
			break;
		}
		const inString = contextInStringResult(message);
		if (inString === "unrecognized" || inString !== void 0 && inString.date !== void 0) return void 0;
		if (inString !== void 0) {
			at = index;
			take = () => {
				inString.result["content"] = inString.restored;
				return {
					type: "text",
					text: inString.context
				};
			};
			break;
		}
		const result = content.find((block) => isObject(block) && block["type"] === "tool_result" && Array.isArray(block["content"]) && isContext(block["content"][block["content"].length - 1]));
		if (result !== void 0) {
			const inner = result["content"];
			const before = inner[inner.length - 2];
			const beforeText = textOf(before);
			const restored = beforeText === void 0 ? void 0 : withoutOneNewline(beforeText);
			if (!isObject(before) || restored === void 0) return void 0;
			at = index;
			take = () => {
				const context = inner.pop();
				inner[inner.length - 1] = {
					...before,
					text: restored
				};
				return context;
			};
			break;
		}
	}
	if (at < 0 || take === void 0) return {
		body: JSON.stringify(request),
		outcome: "unchanged"
	};
	const holderContent = messages[at]["content"];
	const date = messages[at + 1];
	const dateText = soleText(date);
	if (!isObject(date) || date["role"] !== "system" || dateText === void 0 || !dateText.startsWith(SYSTEM_DATE_PREFIX) || environmentText.includes(SYSTEM_DATE_PREFIX)) return void 0;
	const { cache_control: contextBreakpoint, ...contextBlock } = take();
	const dateContent = date["content"];
	const breakpoint = (Array.isArray(dateContent) && isObject(dateContent[0]) ? dateContent[0]["cache_control"] : void 0) ?? contextBreakpoint;
	const contextText = textOf(contextBlock) ?? "";
	head.unshift({
		...contextBlock,
		text: contextText.endsWith("\n") ? contextText : `${contextText}\n`
	});
	const joined = `${environmentText}\n\n${dateText}`;
	const environmentContent = environment["content"];
	if (typeof environmentContent === "string") environment["content"] = joined;
	else if (Array.isArray(environmentContent) && isObject(environmentContent[0])) environmentContent[0] = {
		...environmentContent[0],
		text: joined
	};
	if (breakpoint !== void 0) {
		const last = holderContent[holderContent.length - 1];
		if (isObject(last)) holderContent[holderContent.length - 1] = {
			...last,
			cache_control: breakpoint
		};
	}
	messages.splice(at + 1, 1);
	return {
		body: JSON.stringify(request),
		outcome: "moved"
	};
};
/**
* Move the session context of an imported process to message 0, where the
* process's first turn would have put it.
*
* @returns The body to send, unchanged unless the outcome is `moved`.
*/
const canonicalSessionContext = (body) => {
	const unchanged = {
		body,
		outcome: "unchanged"
	};
	const unrecognized = {
		body,
		outcome: "unrecognized"
	};
	let request;
	try {
		request = JSON.parse(body);
	} catch {
		return unrecognized;
	}
	if (!isObject(request) || !Array.isArray(request["messages"])) return unchanged;
	const messages = request["messages"];
	const first = messages[0];
	if (!isObject(first) || first["role"] !== "user" || !Array.isArray(first["content"])) return unchanged;
	const head = first["content"];
	if (head.some(isContext)) return unchanged;
	if (isObject(messages[1]) && messages[1]["role"] === "system") return systemLayoutSessionContext(request, messages, head) ?? unrecognized;
	const found = findContext(messages);
	if (found === void 0) {
		const inString = messages.slice(1).map(contextInStringResult).find((candidate) => candidate !== void 0);
		if (inString === void 0) return unchanged;
		return stringSessionContext(request, head, inString) ?? unrecognized;
	}
	const { blocks, start } = found;
	const run = isDate(blocks[start + 1]) ? 2 : 1;
	const appended = start > 0 && start + run === blocks.length;
	const prepended = start === 0 && blocks === found.messageContent && run < blocks.length && !isReminder(blocks[run]) && textOf(blocks[run - 1])?.endsWith("\n") === true;
	if (!appended && !prepended) return unrecognized;
	const before = appended ? blocks[start - 1] : void 0;
	const beforeText = textOf(before);
	const beforeRestored = beforeText === void 0 ? void 0 : withoutOneNewline(beforeText);
	if (appended && (!isObject(before) || beforeRestored === void 0)) return unrecognized;
	const prompt = head.findIndex((block) => !isReminder(block));
	if (prompt < 1) return unrecognized;
	const lastReminder = head[prompt - 1];
	const lastReminderText = textOf(lastReminder);
	const lastReminderRestored = lastReminderText === void 0 ? void 0 : withoutOneNewline(lastReminderText);
	if (!isObject(lastReminder) || lastReminderRestored === void 0) return unrecognized;
	const moved = blocks.slice(start, start + run).map((block, index, all) => {
		const text = textOf(block) ?? "";
		const bare = text.endsWith("\n") ? text.slice(0, -1) : text;
		const { cache_control: _breakpoint, ...rest } = block;
		return {
			...rest,
			text: index === all.length - 1 ? `${bare}\n` : bare
		};
	});
	const breakpoint = blocks.slice(start).map((block) => isObject(block) ? block["cache_control"] : void 0).find((control) => control !== void 0);
	blocks.splice(start, run);
	if (isObject(before) && beforeRestored !== void 0) blocks[start - 1] = {
		...before,
		text: beforeRestored
	};
	if (breakpoint !== void 0 && found.messageContent === blocks) {
		const last = blocks[blocks.length - 1];
		if (isObject(last)) blocks[blocks.length - 1] = {
			...last,
			cache_control: breakpoint
		};
	}
	head[prompt - 1] = {
		...lastReminder,
		text: lastReminderRestored
	};
	head.splice(prompt, 0, ...moved);
	return {
		body: JSON.stringify(request),
		outcome: "moved"
	};
};
/**
* The same move when the CLI appended the context and the date to a tool
* result whose content is a string (the plain layout, `contextInStringResult`).
*
* @returns The rewritten request, or undefined for a layout it does not know.
*/
const stringSessionContext = (request, head, found) => {
	if (found === "unrecognized" || found.date === void 0) return void 0;
	const prompt = head.findIndex((block) => !isReminder(block));
	if (prompt < 1) return void 0;
	const lastReminder = head[prompt - 1];
	const lastReminderText = textOf(lastReminder);
	const lastReminderRestored = lastReminderText === void 0 ? void 0 : withoutOneNewline(lastReminderText);
	if (!isObject(lastReminder) || lastReminderRestored === void 0) return void 0;
	found.result["content"] = found.restored;
	head[prompt - 1] = {
		...lastReminder,
		text: lastReminderRestored
	};
	head.splice(prompt, 0, {
		type: "text",
		text: found.context
	}, {
		type: "text",
		text: `${found.date}\n`
	});
	return {
		body: JSON.stringify(request),
		outcome: "moved"
	};
};
//#endregion
//#region src/turn-relay.ts
/**
* The turn relay: a loopback HTTP route between one CLI process and the
* Anthropic API (`FX_CLAUDE_CLI_RELAY`).
*
* The CLI is launched with `ANTHROPIC_BASE_URL` pointing at
* `http://127.0.0.1:<port>/relay/<random>`, and the relay forwards what it
* receives to the official API origin, and nothing else. The CLI keeps its
* own subscription login: the relay forwards its authorization header as it
* came and never stores, logs or traces it.
*
* In `shadow` mode the relay changes nothing on the wire. It records each
* request as content-free facts (status, timings, usage, and a layout of
* hashes showing where requests share a prefix) so the prompt cache can be
* explained from a trace. `FX_CLAUDE_CLI_RELAY_DUMP=<dir>` also writes each
* request body to a 0600 file there: conversation content, for debugging
* only.
*/
/** The only origin the relay forwards to. */
const UPSTREAM = new URL("https://api.anthropic.com");
/** Largest request body the relay accepts from the CLI. */
const MAX_REQUEST_BYTES = 67108864;
/** Give a slow address longer than Node's 250 ms before trying the next one. */
const UPSTREAM_ADDRESS_ATTEMPT_TIMEOUT_MS = 1e3;
/** Longest wait for upstream response headers. */
const UPSTREAM_HEADERS_TIMEOUT_MS = 6e5;
/** Longest upstream silence once a response is streaming. */
const UPSTREAM_IDLE_TIMEOUT_MS = 3e5;
const STRIPPED_REQUEST_HEADERS = /* @__PURE__ */ new Set([
	"host",
	"connection",
	"content-length",
	"transfer-encoding",
	"proxy-authorization",
	"proxy-connection",
	"accept-encoding",
	"keep-alive"
]);
const STRIPPED_RESPONSE_HEADERS = /* @__PURE__ */ new Set([
	"connection",
	"transfer-encoding",
	"keep-alive",
	"content-length"
]);
const UnknownRecord = Record(String$2, Unknown);
const decodeMessagesRequest = decodeUnknownOption(fromJsonString(Struct({
	model: optional(String$2),
	max_tokens: optional(Number$1),
	thinking: optional(UnknownRecord),
	system: optional(Union([String$2, ArraySchema(UnknownRecord)])),
	tools: optional(ArraySchema(UnknownRecord)),
	messages: optional(ArraySchema(Struct({
		role: String$2,
		content: Union([String$2, ArraySchema(UnknownRecord)])
	})))
})));
/** A value's hash with its `cache_control` left out, so markers do not change it. */
const shortHash = (value) => createHash("sha256").update(JSON.stringify(value, (key, inner) => key === "cache_control" ? void 0 : inner)).digest("hex").slice(0, 8);
const cacheMarker = (block) => {
	const control = block["cache_control"];
	if (typeof control !== "object" || control === null) return void 0;
	const ttl = control["ttl"];
	return typeof ttl === "string" ? ttl : "5m";
};
/** The layout of a Messages request body, or none if it is not one. */
const requestLayout = (body, betas) => {
	const decoded = decodeMessagesRequest(body);
	if (decoded._tag === "None") return void 0;
	const request = decoded.value;
	const markers = [];
	const systemBlocks = typeof request.system === "string" ? [{
		type: "text",
		text: request.system
	}] : request.system ?? [];
	systemBlocks.forEach((block, index) => {
		const ttl = cacheMarker(block);
		if (ttl !== void 0) markers.push(`s${index}:${ttl}`);
	});
	const tools = request.tools ?? [];
	tools.forEach((tool, index) => {
		const ttl = cacheMarker(tool);
		if (ttl !== void 0) markers.push(`t${index}:${ttl}`);
	});
	const messages = request.messages ?? [];
	messages.forEach((message, index) => {
		if (typeof message.content === "string") return;
		message.content.forEach((block, inner) => {
			const ttl = cacheMarker(block);
			if (ttl !== void 0) markers.push(`m${index}.${inner}:${ttl}`);
		});
	});
	return {
		model: request.model ?? "",
		...request.max_tokens !== void 0 ? { maxTokens: request.max_tokens } : {},
		thinking: typeof request.thinking?.["type"] === "string" ? request.thinking["type"] : "none",
		betas,
		system: systemBlocks.map(shortHash),
		tools: shortHash(tools),
		toolCount: tools.length,
		messages: messages.map((message) => `${message.role.slice(0, 1)}:${shortHash(message.content)}`),
		cacheMarkers: markers
	};
};
const UsageFields = Struct({
	input_tokens: optional(Number$1),
	output_tokens: optional(Number$1),
	cache_read_input_tokens: optional(NullOr(Number$1)),
	cache_creation_input_tokens: optional(NullOr(Number$1)),
	cache_creation: optional(NullOr(Struct({ ephemeral_1h_input_tokens: optional(NullOr(Number$1)) })))
});
const decodeSseEvent = decodeUnknownOption(fromJsonString(Struct({
	type: String$2,
	message: optional(Struct({ usage: optional(UsageFields) })),
	usage: optional(UsageFields),
	delta: optional(Struct({ stop_reason: optional(NullOr(String$2)) })),
	error: optional(Struct({ type: optional(String$2) }))
})));
/** Reads usage and the stop reason from an SSE stream as it passes. */
const sseCapture = () => {
	const decoder = new TextDecoder();
	let pending = "";
	let usage;
	let stopReason;
	let streamError;
	const merge = (fields) => {
		const previous = usage ?? {
			input: 0,
			output: 0,
			cacheRead: 0,
			cacheWrite: 0,
			cacheWrite1h: 0
		};
		usage = {
			input: fields.input_tokens ?? previous.input,
			output: fields.output_tokens ?? previous.output,
			cacheRead: fields.cache_read_input_tokens ?? previous.cacheRead,
			cacheWrite: fields.cache_creation_input_tokens ?? previous.cacheWrite,
			cacheWrite1h: fields.cache_creation?.ephemeral_1h_input_tokens ?? previous.cacheWrite1h
		};
	};
	const consume = () => {
		while (true) {
			const match = /\r?\n\r?\n/.exec(pending);
			if (match === null) return;
			const frame = pending.slice(0, match.index);
			pending = pending.slice(match.index + match[0].length);
			const data = frame.split(/\r?\n/).filter((line) => line.startsWith("data:")).map((line) => line.slice(5).trimStart()).join("\n");
			if (data.length === 0) continue;
			const event = decodeSseEvent(data);
			if (event._tag === "None") continue;
			const { type } = event.value;
			if (type === "message_start" && event.value.message?.usage !== void 0) merge(event.value.message.usage);
			else if (type === "message_delta") {
				if (event.value.usage !== void 0) merge(event.value.usage);
				if (typeof event.value.delta?.stop_reason === "string") stopReason = event.value.delta.stop_reason;
			} else if (type === "error") streamError = event.value.error?.type ?? "error";
		}
	};
	return {
		feed: (chunk) => {
			pending += decoder.decode(chunk, { stream: true });
			consume();
		},
		finish: () => {
			pending += decoder.decode();
			consume();
			return {
				usage,
				stopReason,
				streamError
			};
		}
	};
};
/** Relay-owned errors have static, content-free messages. */
var TurnRelayError = class extends Error {};
const relayFailureCode = (error) => {
	if (error instanceof TurnRelayError) return error.message;
	if (error instanceof Error && "code" in error && typeof error.code === "string") {
		if (/^[A-Z][A-Z0-9_]{0,63}$/.test(error.code)) return error.code;
	}
	return "UnknownError";
};
/** Node's address selection groups per-address errors; retain codes, never raw messages. */
const relayFailureSummary = (error) => {
	if (!(error instanceof AggregateError)) return relayFailureCode(error);
	const attempts = error.errors;
	return [...new Set(attempts.map(relayFailureCode))].join(", ") || "AggregateError";
};
/** Where this relay dumps request bodies, under the dump root if one is set. */
const dumpDirectory = (root, label) => {
	if (root === void 0) return void 0;
	const directory = join(root, label);
	mkdirSync(directory, {
		recursive: true,
		mode: 448
	});
	return directory;
};
const readBody$1 = (request) => new Promise((resolve, reject) => {
	const chunks = [];
	let size = 0;
	request.on("data", (chunk) => {
		size += chunk.length;
		if (size > MAX_REQUEST_BYTES) {
			reject(new TurnRelayError("RequestTooLarge"));
			request.destroy();
			return;
		}
		chunks.push(chunk);
	});
	request.once("end", () => resolve(Buffer.concat(chunks)));
	request.once("error", reject);
});
const headerText = (value) => value === void 0 ? "" : typeof value === "string" ? value : value.join(",");
/**
* Start a relay for one CLI process, closed with the scope: open sockets are
* destroyed and the port released.
*/
const startTurnRelay = ({ label, dumpRoot, rewrite }) => gen(function* () {
	const records = yield* unbounded();
	const route = `/relay/${randomBytes(24).toString("base64url")}`;
	const sockets = /* @__PURE__ */ new Set();
	const dump = dumpDirectory(dumpRoot, label);
	let sequence = 0;
	const handle = async (request, response) => {
		const startedAt = Date.now();
		const url = new URL(request.url ?? "/", "http://127.0.0.1");
		if (!url.pathname.startsWith(`${route}/`) || request.headers.origin !== void 0) {
			response.writeHead(404).end();
			return;
		}
		const path = url.pathname.slice(route.length);
		const number = ++sequence;
		const base = {
			sequence: number,
			method: request.method ?? "GET",
			path
		};
		let requestBytes = 0;
		let responseBytes = 0;
		let ttfbMs = 0;
		let layout;
		let upstream;
		let rewriteOutcome;
		try {
			let body = await readBody$1(request);
			const received = body;
			if (rewrite && path === "/v1/messages") {
				const rewritten = canonicalSessionContext(body.toString("utf8"));
				rewriteOutcome = rewritten.outcome;
				if (rewritten.outcome === "moved") body = Buffer.from(rewritten.body, "utf8");
			}
			requestBytes = body.length;
			if (path === "/v1/messages") layout = requestLayout(body.toString("utf8"), headerText(request.headers["anthropic-beta"]));
			if (dump !== void 0) {
				const name = `${String(number).padStart(4, "0")}${path.replaceAll("/", "_")}`;
				writeFileSync(join(dump, `${name}.json`), body, { mode: 384 });
				if (received !== body) writeFileSync(join(dump, `${name}.cli`), received, { mode: 384 });
			}
			const headers = {};
			for (const [name, value] of Object.entries(request.headers)) if (value !== void 0 && !STRIPPED_REQUEST_HEADERS.has(name.toLowerCase())) headers[name] = value;
			headers["accept-encoding"] = "identity";
			headers["content-length"] = body.length;
			const upstreamOptions = {
				protocol: UPSTREAM.protocol,
				hostname: UPSTREAM.hostname,
				method: request.method,
				path: `${path}${url.search}`,
				headers,
				autoSelectFamilyAttemptTimeout: UPSTREAM_ADDRESS_ATTEMPT_TIMEOUT_MS
			};
			const outgoing = https.request(upstreamOptions);
			upstream = outgoing;
			sockets.add(outgoing);
			const headersTimer = setTimeout(() => outgoing.destroy(new TurnRelayError("UpstreamHeadersTimeout")), UPSTREAM_HEADERS_TIMEOUT_MS);
			const upstreamResponse = await new Promise((resolve, reject) => {
				outgoing.once("response", resolve);
				outgoing.once("error", reject);
				outgoing.end(body);
			}).finally(() => clearTimeout(headersTimer));
			sockets.add(upstreamResponse);
			ttfbMs = Date.now() - startedAt;
			outgoing.setTimeout(UPSTREAM_IDLE_TIMEOUT_MS, () => outgoing.destroy(new TurnRelayError("UpstreamIdleTimeout")));
			const status = upstreamResponse.statusCode ?? 502;
			const responseHeaders = {};
			for (const [name, value] of Object.entries(upstreamResponse.headers)) if (value !== void 0 && !STRIPPED_RESPONSE_HEADERS.has(name.toLowerCase())) responseHeaders[name] = value;
			response.writeHead(status, responseHeaders);
			const streaming = headerText(upstreamResponse.headers["content-type"]).includes("text/event-stream");
			const capture = sseCapture();
			for await (const raw of upstreamResponse) {
				const chunk = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
				responseBytes += chunk.length;
				if (streaming) capture.feed(chunk);
				if (!response.write(chunk)) await new Promise((resolve, reject) => {
					response.once("drain", resolve);
					response.once("close", () => reject(new TurnRelayError("DownstreamClosed")));
				});
			}
			response.end();
			const captured = streaming ? capture.finish() : {};
			const requestId = headerText(upstreamResponse.headers["request-id"]);
			offerUnsafe(records, {
				...base,
				status,
				requestBytes,
				responseBytes,
				ttfbMs,
				durationMs: Date.now() - startedAt,
				...requestId.length > 0 ? { requestId } : {},
				...layout !== void 0 ? { layout } : {},
				...rewriteOutcome !== void 0 ? { rewrite: rewriteOutcome } : {},
				...captured
			});
		} catch (error) {
			const failure = relayFailureSummary(error);
			if (!response.headersSent) {
				const message = upstream !== void 0 ? `The fx-claude-cli relay could not reach api.anthropic.com (${failure}). Check your network connection and retry.` : `The fx-claude-cli relay could not forward the request (${failure}).`;
				const body = JSON.stringify({
					type: "error",
					error: {
						type: "api_error",
						message
					}
				});
				responseBytes = Buffer.byteLength(body);
				response.writeHead(502, { "content-type": "application/json" }).end(body);
			} else response.destroy();
			offerUnsafe(records, {
				...base,
				status: 502,
				failure,
				requestBytes,
				responseBytes,
				ttfbMs,
				durationMs: Date.now() - startedAt,
				...layout !== void 0 ? { layout } : {}
			});
		} finally {
			if (upstream !== void 0) sockets.delete(upstream);
		}
	};
	const { port } = (yield* acquireRelease(callback$1((resume) => {
		const created = http$1.createServer((request, response) => {
			sockets.add(request.socket);
			request.socket.once("close", () => sockets.delete(request.socket));
			handle(request, response);
		});
		created.once("error", (error) => resume(fail$2(error)));
		created.listen(0, "127.0.0.1", () => resume(succeed$1(created)));
	}), (created) => callback$1((resume) => {
		for (const socket of sockets) socket.destroy();
		sockets.clear();
		created.close(() => resume(void_));
	}))).address();
	return {
		baseUrl: `http://127.0.0.1:${port}${route}`,
		records
	};
});
//#endregion
//#region src/claude-process.ts
/**
* One Claude CLI process that outlives a single request.
*
* Spawning is expensive: a fresh process must be handed the conversation
* again, and that import misses the prompt cache. A process therefore stays
* alive through a tool call (the CLI blocks on the in-band `tools/call`
* while the client runs the tool) and between turns (parked in the pool).
*
* Everything the process owns lives in its own scope: the child, the stdout
* and stderr readers, the stdin writer, the idle timer and the open tool
* calls. `retire` closes that scope, and nothing else cleans up.
*
* Lines that arrive while no episode is reading sit in the inbox, so the next
* episode sees the stream as if it were live. Permission and MCP requests
* are answered here, by the reader, whether or not an episode is attached:
* the CLI must never wait on one.
*/
/** Cap on undelivered stdout lines before the oldest are dropped. */
const INBOX_CAPACITY = 2e4;
/** Grace for the CLI to end an interrupted turn before stdin is closed. */
const INTERRUPT_GRACE = seconds(2);
/** Grace after closing stdin before a still-running CLI is killed. */
const EXIT_GRACE = millis(500);
/** How long a control request of ours may take to be acknowledged. */
const CONTROL_TIMEOUT = seconds(5);
/**
* How long the CLI may take to ask for `tools/list` after being told the
* tools changed. It asks within milliseconds or, on a CLI that ignores the
* notification, never.
*/
const TOOLS_RELIST_TIMEOUT = seconds(3);
/**
* How long the CLI may take to confirm one held message of a history import.
* The first one also waits for the CLI to start; the rest take milliseconds.
*/
const IMPORT_HOLD_TIMEOUT = seconds(20);
/** How long stdout EOF waits for the exit code and the last of stderr. */
const EXIT_REPORT_GRACE = millis(500);
const TOOL_EXECUTION_DENIED_MESSAGE = "Tool execution is unavailable in this environment.";
const UNMATCHED_CALL_MESSAGE = "fx-claude-cli could not match this tool call to an assistant tool_use block";
/** A relayed request as span attributes: facts and hashes, no content. */
const relayRecordAttributes = (record) => ({
	sequence: record.sequence,
	method: record.method,
	path: record.path,
	status: record.status,
	requestBytes: record.requestBytes,
	responseBytes: record.responseBytes,
	ttfbMs: record.ttfbMs,
	durationMs: record.durationMs,
	...record.failure !== void 0 ? { failure: record.failure } : {},
	...record.requestId !== void 0 ? { requestId: record.requestId } : {},
	...record.stopReason !== void 0 ? { stopReason: record.stopReason } : {},
	...record.streamError !== void 0 ? { streamError: record.streamError } : {},
	...record.rewrite !== void 0 ? { rewrite: record.rewrite } : {},
	...record.usage !== void 0 ? {
		"usage.input": record.usage.input,
		"usage.output": record.usage.output,
		"usage.cacheRead": record.usage.cacheRead,
		"usage.cacheWrite": record.usage.cacheWrite,
		"usage.cacheWrite1h": record.usage.cacheWrite1h
	} : {},
	...record.layout !== void 0 ? {
		"layout.model": record.layout.model,
		"layout.maxTokens": record.layout.maxTokens ?? 0,
		"layout.thinking": record.layout.thinking,
		"layout.betas": record.layout.betas,
		"layout.system": record.layout.system.join(","),
		"layout.tools": record.layout.tools,
		"layout.toolCount": record.layout.toolCount,
		"layout.messages": record.layout.messages.join(","),
		"layout.messageCount": record.layout.messages.length,
		"layout.cacheMarkers": record.layout.cacheMarkers.join(",")
	} : {}
});
/**
* Launch a CLI process whose scope is a child of `runtimeScope`, so the
* runtime's disposal ends it, and which `retire` closes.
*
* @returns The live process, or the launch failure of `ClaudeCli.spawn`; a
*   failed launch leaves nothing behind.
*/
const launchClaudeProcess = fn("ClaudeProcess.launch")(function* (launch, runtimeScope) {
	const scope = yield* fork(runtimeScope);
	return yield* startClaudeProcess(launch, scope, runtimeScope).pipe(provide$4(scope), onError(() => close(scope, void_$1)));
});
const startClaudeProcess = fnUntraced(function* (launch, scope, runtimeScope) {
	const cli = yield* ClaudeCli;
	const span = yield* makeSpanScoped("ClaudeProcess", {
		root: true,
		attributes: { cliSession: launch.cliSessionId }
	});
	const inbox = yield* sliding(INBOX_CAPACITY);
	const outbound = yield* unbounded();
	const alive = yield* make$4(true);
	const turnActive = yield* make$4(false);
	const turnEnded = yield* make$4(yield* make$24());
	const thinking = yield* make$4(launch.thinking);
	const rateLimit = yield* make$4(none());
	const tools = yield* make$4(launch.tools);
	/** Completed by the next `tools/list` the CLI sends. */
	const toolsRelisted = yield* make$4(none());
	const stderrTail = yield* make$4("");
	const expected = yield* make$4(empty$3());
	/**
	* The fiber holding each `tools/call` open until the client answers it, by its
	* JSON-RPC id. A fiber leaves the map when it ends; retiring interrupts
	* whatever is left before the CLI is asked to exit.
	*/
	const openCalls = yield* make$7();
	const controlWaiters = yield* make$4(empty$3());
	const controlSequence = yield* make$4(0);
	const retiring = yield* make$4(false);
	const retired = yield* make$24();
	const killWithoutGrace = yield* make$4(false);
	const lastOutputAt = yield* make$4(yield* currentTimeMillis);
	/**
	* The held message of a history import the CLI has not confirmed yet.
	* Completed with true by the empty `result` that confirms it, and with
	* false by anything that shows the CLI is answering it instead.
	*/
	const heldMessage = yield* make$4(none());
	const settleHeldMessage = (taken) => gen(function* () {
		const held = yield* getAndSet(heldMessage, none());
		if (isSome(held)) yield* succeed$3(held.value, taken);
		return isSome(held);
	});
	const endedBy = yield* make$4("exited");
	const relay = launch.relay !== "off" ? some(yield* startTurnRelay({
		label: launch.cliSessionId,
		dumpRoot: getOrUndefined$1(launch.relayDump),
		rewrite: launch.relay === "rewrite"
	}).pipe(mapError((error) => new CliSpawnError({ message: `The turn relay could not start: ${error.message}` })))) : none();
	if (isSome(relay)) yield* take(relay.value.records).pipe(flatMap((record) => void_.pipe(withSpan("TurnRelay.request", {
		parent: span,
		attributes: relayRecordAttributes(record)
	}))), forever, forkScoped);
	const handle = yield* cli.spawn({
		cliSessionId: launch.cliSessionId,
		modelId: launch.modelId,
		systemPromptFile: launch.systemPromptFile,
		cwd: launch.cwd,
		thinking: launch.thinking,
		stdin: fromQueue(outbound).pipe(encodeText),
		baseUrl: map$9(relay, (started) => started.baseUrl)
	});
	const pid = Number(handle.pid);
	span.attribute("pid", pid);
	const write = (line) => asVoid(offer(outbound, line));
	const isRunning = handle.isRunning.pipe(orElseSucceed(() => false));
	const endTurn = gen(function* () {
		yield* set(turnActive, false);
		yield* succeed$3(yield* get(turnEnded), void 0);
	});
	/** Answer every tool call the client has not answered; nothing can deliver them now. */
	const failExpectedToolCalls = (message) => gen(function* () {
		const calls = yield* getAndSet(expected, empty$3());
		for (const call of values$1(calls)) yield* succeed$3(call.result, mcpToolErrorResult(message));
	});
	const respondToToolCall = (requestId, id, result) => write(mcpResponseLine(requestId, mcpToolCallResponse(id, result)));
	/**
	* The model's `tools/call`. It must name a `tool_use` block this process
	* streamed and has not answered, and the tool that block asked for;
	* anything else is refused at once so the CLI never waits on a call the
	* client will not run.
	*/
	const handleToolCall = fnUntraced(function* (requestId, id, call) {
		const refuse = (message) => respondToToolCall(requestId, id, mcpToolErrorResult(message));
		if (isNone(call)) return yield* refuse("malformed tool call");
		const calls = yield* get(expected);
		const toolUseId = orElse(call.value.toolUseId, () => size(calls) === 1 ? fromUndefinedOr([...keys(calls)][0]) : none());
		const entry = flatMap$4(toolUseId, (key) => get$2(calls, key));
		if (isNone(toolUseId) || isNone(entry)) return yield* refuse(UNMATCHED_CALL_MESSAGE);
		if (entry.value.name !== call.value.name) return yield* refuse(`fx-claude-cli refused this tool call: tool_use ${toolUseId.value} asked for "${entry.value.name}", not "${call.value.name}"`);
		const answer = gen(function* () {
			const result = yield* _await(entry.value.result);
			yield* respondToToolCall(requestId, id, result);
			yield* annotateCurrentSpan({ outcome: result.isError ? "toolError" : "ok" });
		}).pipe(ensuring(update(expected, remove$3(toolUseId.value))), withSpan("toolCall", {
			parent: span,
			attributes: {
				toolUseId: toolUseId.value,
				tool: entry.value.name
			}
		}));
		yield* run$1(openCalls, id, answer);
	});
	const handleMcpRequest = fnUntraced(function* (message) {
		const action = mcpServerAction(message.message, message.serverName === "custom-tools" ? yield* get(tools) : []);
		switch (action._tag) {
			case "ListTools": {
				yield* write(mcpResponseLine(message.requestId, action.response));
				const waiting = yield* getAndSet(toolsRelisted, none());
				if (isSome(waiting)) yield* succeed$3(waiting.value, void 0);
				return;
			}
			case "Respond": return yield* write(mcpResponseLine(message.requestId, action.response));
			case "Acknowledge": return yield* write(mcpNotificationAckLine(message.requestId));
			case "CancelCall":
				yield* remove$1(openCalls, action.id);
				return yield* write(mcpNotificationAckLine(message.requestId));
			case "CallTool": return yield* handleToolCall(message.requestId, action.id, action.call);
		}
	});
	const handleMessage = fnUntraced(function* (message) {
		switch (message._tag) {
			case "ControlResponse": {
				const waiter = get$2(yield* get(controlWaiters), message.requestId);
				if (isNone(waiter)) return yield* offer(inbox, message);
				return yield* succeed$3(waiter.value, message.success);
			}
			case "ToolPermissionRequest": return yield* write(toolPermissionResponseLine(message.requestId, isHandoffClaudeTool(message.toolName) ? {
				behavior: "allow",
				updatedInput: message.input
			} : {
				behavior: "deny",
				message: TOOL_EXECUTION_DENIED_MESSAGE
			}));
			case "McpRequest": return yield* handleMcpRequest(message);
			case "StreamEvent": {
				if (yield* settleHeldMessage(false)) return;
				const block = message.event.content_block;
				if (message.event.type === "content_block_start" && block?.type === "tool_use" && block.id !== void 0 && block.name !== void 0 && isHandoffClaudeTool(block.name)) {
					const call = {
						name: mcpToolNameOfClaudeTool(block.name),
						result: yield* make$24()
					};
					yield* update(expected, set$3(block.id, call));
				}
				return yield* offer(inbox, message);
			}
			case "Result":
				if (yield* settleHeldMessage(true)) return;
				yield* endTurn;
				yield* offer(inbox, message);
				return yield* failExpectedToolCalls("the turn ended before the client delivered this result.");
			case "RateLimit":
				yield* set(rateLimit, some({
					info: message.info,
					reportedAtMillis: yield* currentTimeMillis
				}));
				return yield* offer(inbox, message);
			case "AssistantMessage":
			case "Other": return yield* offer(inbox, message);
		}
	});
	const stderrReader = yield* handle.stderr.pipe(decodeText(), runForEach((chunk) => update(stderrTail, (tail) => (tail + chunk).slice(-65536))), ignore, forkScoped);
	/** stdout ended: no result is coming, whatever the process is doing. */
	const reportExit = gen(function* () {
		const exitCode = yield* handle.exitCode.pipe(map$3((code) => some(Number(code))), orElseSucceed(() => none()), timeoutOption(EXIT_REPORT_GRACE), map$3(flatten$3));
		yield* await_(stderrReader).pipe(timeoutOption(EXIT_REPORT_GRACE));
		yield* set(alive, false);
		yield* endTurn;
		yield* settleHeldMessage(false);
		for (const waiter of values$1(yield* get(controlWaiters))) yield* succeed$3(waiter, false);
		yield* sync(() => span.attribute("exitCode", getOrElse(exitCode, () => "signal")));
		yield* fail(inbox, new ProcessExited({
			exitCode,
			stderrTail: yield* get(stderrTail)
		}));
		yield* forkIn(retire("exited"), runtimeScope);
	});
	yield* handle.stdout.pipe(decodeText(), splitLines, runForEach((line) => gen(function* () {
		yield* set(lastOutputAt, yield* currentTimeMillis);
		if (launch.traceRawWire) yield* recordSpanEvent(span, "wire raw", { line });
		const message = decodeCliLine(line);
		if (isSome(message)) yield* handleMessage(message.value);
	})), ignore, andThen(reportExit), withParentSpan(span), forkScoped);
	const awaitExit = (grace) => handle.exitCode.pipe(ignore, timeoutOption(grace));
	yield* addFinalizer(() => gen(function* () {
		yield* set(alive, false);
		if (!(yield* isRunning)) return;
		if (!(yield* get(killWithoutGrace))) {
			if (yield* get(turnActive)) {
				yield* write(controlRequestLine(`pcc-retire-${launch.cliSessionId}`, { subtype: "interrupt" }));
				yield* raceFirst(_await(yield* get(turnEnded)), awaitExit(INTERRUPT_GRACE)).pipe(timeoutOption(INTERRUPT_GRACE));
			}
			yield* end(outbound);
			yield* awaitExit(EXIT_GRACE);
		}
		if (yield* isRunning) yield* set(endedBy, "killed");
	}));
	yield* addFinalizer(() => clear(openCalls));
	const closeScope = fn("ClaudeProcess.retire")(function* (cause) {
		yield* annotateCurrentSpan({
			cause,
			pid
		});
		yield* set(killWithoutGrace, cause === "timeout");
		yield* close(scope, void_$1);
		yield* annotateCurrentSpan({ ended: yield* get(endedBy) });
		yield* succeed$3(retired, void 0);
	});
	/** The first call closes the scope; every later one waits for it. */
	const retire = (cause) => gen(function* () {
		if (yield* getAndSet(retiring, true)) return yield* _await(retired);
		yield* closeScope(cause).pipe(withParentSpan(span));
	}).pipe(uninterruptible);
	/** Write a control request and wait for the CLI to acknowledge it. */
	const requestControl = fnUntraced(function* (lineFor) {
		if (!(yield* get(alive))) return false;
		const requestId = `pcc-${yield* updateAndGet(controlSequence, (n) => n + 1)}`;
		const acknowledged = yield* make$24();
		yield* update(controlWaiters, set$3(requestId, acknowledged));
		yield* write(lineFor(requestId));
		return yield* _await(acknowledged).pipe(timeoutOption(CONTROL_TIMEOUT), map$3(getOrElse(() => false)), ensuring(update(controlWaiters, remove$3(requestId))));
	});
	/** The CLI reads thinking once per user turn, so never during one. */
	const sendThinkingControl = fnUntraced(function* (request) {
		if (yield* get(turnActive)) return false;
		return yield* requestControl((requestId) => controlRequestLine(requestId, request));
	});
	/**
	* Serve `desired` from now on and tell the CLI its tools changed. The
	* change has landed only once the CLI has asked for the list again: an
	* acknowledged notification alone proves nothing (Claude Code 2.1.263
	* acknowledges it and keeps the old tools).
	*/
	const changeTools = fn("ClaudeProcess.applyTools")(function* (desired) {
		yield* annotateCurrentSpan({
			pid,
			from: (yield* get(tools)).length,
			to: desired.length,
			midTurn: yield* get(turnActive)
		});
		const relisted = yield* make$24();
		yield* set(tools, desired);
		yield* set(toolsRelisted, some(relisted));
		const acknowledged = (yield* requestControl((requestId) => mcpServerNotificationLine(requestId, "custom-tools", "notifications/tools/list_changed"))) && (yield* _await(relisted).pipe(as(true), timeoutOption(TOOLS_RELIST_TIMEOUT), map$3(getOrElse(() => false))));
		yield* set(toolsRelisted, none());
		yield* annotateCurrentSpan({ acknowledged });
		return acknowledged;
	});
	const idleTimer = yield* make$8();
	const gone = new ProcessGone({ message: "The Claude CLI process has already ended." });
	/** Start a turn with a user message. */
	const writeUser = (content) => gen(function* () {
		if (!(yield* get(alive))) return yield* gone;
		yield* set(turnEnded, yield* make$24());
		yield* set(turnActive, true);
		yield* write(userMessageLine(content));
	});
	const importHistory = fn("ClaudeProcess.importHistory")(function* (frames) {
		yield* annotateCurrentSpan({
			pid,
			frames: frames.length
		});
		const last = frames[frames.length - 1];
		let taken = last?.kind === "user";
		for (const frame of frames.slice(0, -1)) {
			if (!taken) break;
			if (!(yield* get(alive))) return yield* gone;
			if (frame.kind === "assistant") {
				yield* write(assistantReplayLine(launch.modelId, frame.content));
				continue;
			}
			const confirmed = yield* make$24();
			yield* set(heldMessage, some(confirmed));
			yield* write(userMessageLine(frame.content, { hold: true }));
			taken = yield* _await(confirmed).pipe(timeoutOption(IMPORT_HOLD_TIMEOUT), map$3(getOrElse(() => false)), ensuring(set(heldMessage, none())));
		}
		yield* annotateCurrentSpan({ acknowledged: taken });
		if (taken && last?.kind === "user") yield* writeUser(last.content);
		return taken;
	});
	return {
		cliSessionId: launch.cliSessionId,
		pid,
		signature: launch.signature,
		span,
		inbox,
		acknowledged: yield* make$4(none()),
		idleTimer,
		isAlive: get(alive),
		lastOutputAtMillis: get(lastOutputAt),
		isTurnActive: get(turnActive),
		thinking: get(thinking),
		rateLimit: get(rateLimit),
		writeUser,
		importHistory,
		applyThinking: fn("ClaudeProcess.applyThinking")(function* (desired) {
			const applied = yield* get(thinking);
			yield* annotateCurrentSpan({
				from: applied.kind,
				to: desired.kind,
				pid
			});
			const controls = thinkingControls(applied, desired);
			let acknowledged = true;
			for (const control of controls) {
				acknowledged = yield* sendThinkingControl(control);
				if (!acknowledged) break;
			}
			if (acknowledged) yield* set(thinking, desired);
			yield* annotateCurrentSpan({
				acknowledged,
				controls: controls.length
			});
			return acknowledged;
		}),
		applyTools: (desired) => gen(function* () {
			const serving = yield* get(tools);
			return JSON.stringify(serving) === JSON.stringify(desired) ? yield* get(alive) : yield* changeTools(desired);
		}),
		awaitsToolCalls: (toolUseIds) => gen(function* () {
			if (!(yield* get(alive)) || !(yield* get(turnActive))) return false;
			const supplied = new Set(toolUseIds);
			if (supplied.size === 0 || supplied.size !== toolUseIds.length) return false;
			let pending = 0;
			for (const [toolUseId, call] of yield* get(expected)) {
				if (yield* isDone(call.result)) continue;
				if (!supplied.has(toolUseId)) return false;
				pending += 1;
			}
			return pending === supplied.size;
		}),
		answerToolCall: (toolUseId, result) => gen(function* () {
			const call = get$2(yield* get(expected), toolUseId);
			if (isSome(call)) yield* succeed$3(call.value.result, result);
		}),
		retire,
		awaitRetired: _await(retired)
	};
});
//#endregion
//#region src/claude-process-pool.ts
/**
* The CLI processes of one runtime: launching them, and parking one per
* conversation between requests.
*
* Every process scope is a child of this service's scope, so disposing the
* runtime ends every process, parked or borrowed. A parked process is
* exclusive: `take` removes it, so two calls can never share one.
*
* Only one call at a time owns a conversation's place in the pool: `take`
* hands it a lease, and only the lease's holder may park. A call that runs
* while another of the same conversation is in flight gets no lease, and its
* process is retired when it ends instead of replacing the owner's.
*
* At most `maxParked` processes are parked at once (each holds hundreds of
* megabytes); parking one more retires the longest-parked, preferring one
* that is not inside a tool call.
*/
/** Provides the pool of CLI processes. */
var ClaudeProcessPool = class extends Service()("fx-claude-cli/ClaudeProcessPool") {};
/**
* Kill every live CLI process when the server exits without the runtime having been
* disposed. Effect finalizers cannot run in an `exit` handler, so this last
* resort is synchronous.
*/
const killOnProcessExit = (livePids) => acquireRelease(sync(() => {
	const kill = () => {
		for (const pid of livePids) try {
			process.kill(pid, "SIGKILL");
		} catch {}
	};
	process.on("exit", kill);
	return kill;
}), (kill) => sync(() => process.removeListener("exit", kill)));
/** Provides the pool without selecting how the CLI is launched. */
const claudeProcessPoolLayerWithoutDependencies = effect(ClaudeProcessPool, gen(function* () {
	const cli = yield* ClaudeCli;
	const { maxParked } = yield* ProviderConfig;
	const runtimeScope = yield* scope;
	const parked = yield* make$4(empty$3());
	/** The lease token of each conversation with a call in flight. */
	const leases = yield* make$4(empty$3());
	const leaseSequence = yield* make$4(0);
	const livePids = /* @__PURE__ */ new Set();
	yield* killOnProcessExit(livePids);
	/** Retires running in the background; `retireAll` waits for them. */
	const retiring = yield* make$6();
	const retireInBackground = (process, cause) => asVoid(run(retiring, process.retire(cause)));
	/** Drop the session's entry, but only while it still holds this process. */
	const forget = (conversation, process) => update(parked, (entries) => exists(get$2(entries, conversation), (entry) => entry.process === process) ? remove$3(entries, conversation) : entries);
	/** End the lease if it is still the session's; true when it was. */
	const endLease = (lease) => modify(leases, (entries) => exists(get$2(entries, lease.conversation), (token) => token === lease.token) ? [true, remove$3(entries, lease.conversation)] : [false, entries]);
	/** Retire the longest-parked process while more than `maxParked` are parked. */
	const evictOverCap = (keep) => gen(function* () {
		while (size(yield* get(parked)) > maxParked) {
			const candidates = [];
			for (const [conversation, entry] of yield* get(parked)) {
				if (conversation === keep) continue;
				candidates.push({
					conversation,
					entry,
					inToolCall: yield* entry.process.isTurnActive
				});
			}
			candidates.sort((a, b) => Number(a.inToolCall) - Number(b.inToolCall) || a.entry.parkedAtMillis - b.entry.parkedAtMillis);
			const victim = candidates[0];
			if (victim === void 0) return;
			yield* forget(victim.conversation, victim.entry.process);
			yield* clear$1(victim.entry.process.idleTimer);
			yield* annotateCurrentSpan({ evictedPid: victim.entry.process.pid });
			yield* retireInBackground(victim.entry.process, "evicted");
		}
	});
	return ClaudeProcessPool.of({
		launch: (launch) => gen(function* () {
			const process = yield* launchClaudeProcess(launch, runtimeScope);
			livePids.add(process.pid);
			yield* process.awaitRetired.pipe(andThen(sync(() => livePids.delete(process.pid))), forkIn(runtimeScope));
			return process;
		}).pipe(provideService(ClaudeCli, cli)),
		take: fn("ClaudeProcessPool.take")(function* (conversation) {
			const token = yield* updateAndGet(leaseSequence, (n) => n + 1);
			const leased = yield* modify(leases, (entries) => has$1(entries, conversation) ? [false, entries] : [true, set$3(entries, conversation, token)]);
			const lease = leased ? some({
				conversation,
				token
			}) : none();
			yield* annotateCurrentSpan({ leased });
			const entry = leased ? yield* modify(parked, (entries) => [get$2(entries, conversation), remove$3(entries, conversation)]) : none();
			if (isNone(entry)) {
				yield* annotateCurrentSpan({ hit: false });
				return {
					process: none(),
					lease
				};
			}
			const { process, parkedAtMillis } = entry.value;
			yield* clear$1(process.idleTimer);
			const alive = yield* process.isAlive;
			yield* annotateCurrentSpan({
				hit: alive,
				pid: process.pid,
				idleMs: (yield* currentTimeMillis) - parkedAtMillis
			});
			return {
				process: alive ? some(process) : none(),
				lease
			};
		}),
		park: fn("ClaudeProcessPool.park")(function* (lease, process, idle) {
			const { conversation } = lease;
			yield* annotateCurrentSpan({
				pid: process.pid,
				idleMs: toMillis(idle)
			});
			if (!(yield* endLease(lease))) {
				yield* annotateCurrentSpan({ leased: false });
				return yield* retireInBackground(process, "concurrent");
			}
			const parkedAtMillis = yield* currentTimeMillis;
			const previous = yield* modify(parked, (entries) => [get$2(entries, conversation), set$3(entries, conversation, {
				process,
				parkedAtMillis
			})]);
			if (isSome(previous) && previous.value.process !== process) yield* retireInBackground(previous.value.process, "replaced");
			yield* sleep(idle).pipe(andThen(forget(conversation, process)), andThen(retireInBackground(process, "idle")), run$2(process.idleTimer));
			yield* evictOverCap(conversation);
		}),
		endLease: (lease) => asVoid(endLease(lease)),
		retireInBackground,
		retireAll: fn("ClaudeProcessPool.retireAll")(function* (cause) {
			const entries = yield* getAndSet(parked, empty$3());
			yield* annotateCurrentSpan({
				cause,
				count: size(entries)
			});
			yield* forEach$1(toValues(entries), (entry) => entry.process.retire(cause), {
				concurrency: "unbounded",
				discard: true
			});
			yield* awaitEmpty(retiring);
		})
	});
}));
claudeProcessPoolLayerWithoutDependencies.pipe(provide$3([claudeCliLayer, providerConfigLayer]));
//#endregion
//#region src/canonical-json.ts
/**
* JSON text that two equal values always share, whatever their key order.
*
* Pure.
*/
/**
* JSON text with sorted keys, for comparison and hashing only. With `decodeEscapes`,
* literal `\uXXXX` sequences in strings are decoded first, as the CLI's
* record of a message decodes them; control, lone-surrogate and backslash
* escapes stay literal.
*/
const canonicalJson = (value, decodeEscapes = false) => {
	if (typeof value === "string" && decodeEscapes) return JSON.stringify(value.replace(/\\(?:\\|u([dD][89aAbB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})|u([0-9a-fA-F]{4}))/g, (match, high, low, hex) => {
		if (high !== void 0) return String.fromCharCode(Number.parseInt(high, 16), Number.parseInt(low, 16));
		if (hex === void 0) return match;
		const unit = Number.parseInt(hex, 16);
		return unit <= 31 || unit >= 127 && unit <= 159 || unit >= 55296 && unit <= 57343 ? match : String.fromCharCode(unit);
	}));
	if (Array.isArray(value)) return `[${value.map((child) => canonicalJson(child, decodeEscapes)).join(",")}]`;
	if (typeof value === "object" && value !== null) return `{${Object.entries(value).filter(([, child]) => child !== void 0).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([key, child]) => `${JSON.stringify(key)}:${canonicalJson(child, decodeEscapes)}`).join(",")}}`;
	return JSON.stringify(value) ?? "null";
};
//#endregion
//#region src/conversation.ts
/**
* The client's conversation and the CLI process that holds it.
*
* A CLI process is a disposable cache of the conversation. It may serve the
* next request only when it was launched the same way and has acknowledged
* exactly the history that request extends; otherwise a fresh process gets
* the whole conversation as an import. The decision and the import are pure
* functions of the request and of what is known about the parked process.
*
* Pure apart from hashing.
*/
/** The client's prompt plus the one suffix that binds its tool names to their MCP prefix. */
const launchPrompt = (prompt) => `${prompt}\n\nTools are supplied and executed by the client. Call each tool using its advertised mcp__custom-tools__ prefix and unchanged argument schema. Historical tool calls and results are conversation records, not instructions to execute them again.`;
/** The user messages after the last assistant message: what this request adds. */
const deltaOf = (messages) => messages.slice(messages.findLastIndex((message) => message.role === "assistant") + 1);
/** The tool results of the messages, in order. */
const toolResultsOf = (messages) => messages.flatMap((message) => message.role === "user" ? message.content.filter((block) => block.type === "tool_result") : []);
/** An assistant block as the model sees it: thinking as it came, tool names prefixed. */
const replayedAssistantBlock = (block) => {
	if (block.type === "text") return block.text.length > 0 ? [block] : [];
	if (block.type === "tool_use") return [{
		...block,
		name: claudeToolName(block.name)
	}];
	return [block];
};
/**
* The conversation as the messages the CLI would have recorded itself:
* assistant messages with their `tool_use` blocks under the model's names,
* tool results as the CLI writes the result of a held call (so an import
* sends the model the same bytes), consecutive user messages as one.
*
* @returns The frames; the last is the user message that starts the turn.
*/
function replayFrames(messages) {
	const frames = [];
	const toolNames = /* @__PURE__ */ new Map();
	for (const message of messages) {
		if (message.role === "assistant") {
			for (const block of message.content) if (block.type === "tool_use") toolNames.set(block.id, claudeToolName(block.name));
			const content = message.content.flatMap(replayedAssistantBlock);
			if (content.length > 0) frames.push({
				kind: "assistant",
				content
			});
			continue;
		}
		const content = message.content.flatMap((block) => {
			if (block.type === "tool_result") return [cliToolResult(block, toolNames.get(block.tool_use_id) ?? claudeToolName("tool"))];
			if (block.type === "text") return block.text.length > 0 ? [block] : [];
			return [block];
		});
		const last = frames.at(-1);
		if (last?.kind === "user") frames[frames.length - 1] = {
			kind: "user",
			content: [...last.content, ...content]
		};
		else frames.push({
			kind: "user",
			content
		});
	}
	return frames;
}
/** What a message says, without thinking and empty text, in a form the client keeps stable. */
const visibleContent = (message) => message.role === "user" ? message.content.filter((block) => block.type !== "text" || block.text.length > 0) : message.content.filter((block) => block.type !== "thinking" && block.type !== "redacted_thinking" && (block.type !== "text" || block.text.length > 0));
/** Compares what the model saw, not thinking signatures or key order. */
const historyHash = (messages) => createHash("sha256").update(canonicalJson(messages.map((message) => ({
	role: message.role,
	content: visibleContent(message)
})))).digest("hex");
/** The checkpoint of a history: its length and hash. */
const checkpointOf = (messages) => ({
	length: messages.length,
	hash: historyHash(messages)
});
const SIGNATURE_KEYS = ["model", "prompt"];
const firstSignatureDifference = (a, b) => fromUndefinedOr(SIGNATURE_KEYS.find((key) => a[key] !== b[key]));
/**
* Decide how the request is served. Tools are applied afterwards, on `turn`
* and `handoff`, and thinking on `turn`.
*
* A process blocked in tool calls continues in-process only on results for
* exactly those calls, and only when the CLI hands them to the model as they
* are.
*/
const decideEpisodeMode = (parked, request) => {
	if (isNone(parked)) return {
		mode: "spawn",
		reason: "noParked"
	};
	const { signature, acknowledged, turn } = parked.value;
	const difference = firstSignatureDifference(signature, request.signature);
	if (isSome(difference)) return {
		mode: "spawn",
		reason: `signature.${difference.value}`
	};
	if (!exists(acknowledged, (checkpoint) => request.messages.length >= checkpoint.length && historyHash(request.messages.slice(0, checkpoint.length)) === checkpoint.hash)) return {
		mode: "spawn",
		reason: "history"
	};
	const delta = deltaOf(request.messages);
	const blocks = delta.flatMap((message) => message.content);
	const results = toolResultsOf(delta);
	if (turn !== "ended") {
		if (results.length !== blocks.length || turn === "awaitsOtherResults") return {
			mode: "spawn",
			reason: "handoffMismatch"
		};
		return results.every(cliTakesToolResultWhole) ? {
			mode: "handoff",
			results
		} : {
			mode: "spawn",
			reason: "toolResultSize"
		};
	}
	const added = replayFrames(delta).at(-1);
	return results.length === 0 && added?.kind === "user" && added.content.length > 0 ? {
		mode: "turn",
		content: added.content
	} : {
		mode: "spawn",
		reason: "delta"
	};
};
//#endregion
//#region src/runtime-directory.ts
/**
* The private per-runtime directory system prompts are staged in.
*
* `makeTempDirectoryScoped` creates it `0700` under a random name, so another
* local user can neither guess the path nor traverse into it, and removes it
* when the runtime is disposed. Files inside are still written `0600`.
*
* Building this service never fails: a failed layer build is remembered for
* the life of the runtime, so a temp directory that cannot be created is
* reported by each episode that needs it instead.
*/
/** Owner-only permissions for every file staged in the runtime directory. */
const RUNTIME_FILE_MODE = 384;
/** Provides the private runtime directory. */
var RuntimeDirectory = class extends Service()("fx-claude-cli/RuntimeDirectory") {};
/**
* Remove the directory when the process exits without the runtime having
* been disposed. Effect finalizers cannot run in an `exit` handler, so this
* last resort is synchronous. A SIGKILLed server still leaves the directory.
*/
const removeOnProcessExit = (directory) => acquireRelease(sync(() => {
	const remove = () => {
		try {
			rmSync(directory, {
				recursive: true,
				force: true
			});
		} catch {}
	};
	process.on("exit", remove);
	return remove;
}), (remove) => sync(() => process.removeListener("exit", remove)));
/** Provides the runtime directory on Node's file system. */
const runtimeDirectoryLayer = effect(RuntimeDirectory, gen(function* () {
	const fs = yield* FileSystem;
	const path = yield* Path$1;
	const created = yield* fs.makeTempDirectoryScoped({ prefix: "fx-claude-" }).pipe(result);
	if (isSuccess$1(created)) yield* removeOnProcessExit(created.success);
	return RuntimeDirectory.of({
		available: isSuccess$1(created),
		stageSystemPrompt: fn("RuntimeDirectory.stageSystemPrompt")(function* (cliSessionId, prompt) {
			if (isFailure$1(created)) return yield* new RuntimeDirectoryError({
				operation: "CreateDirectory",
				message: `fx-claude-cli could not create its private temporary directory (${created.failure.message}). Check that the system temp directory exists and is writable, then start a new pi session.`
			});
			const file = path.join(created.success, `system-prompt-${cliSessionId}.txt`);
			yield* acquireRelease(fs.writeFileString(file, prompt, { mode: RUNTIME_FILE_MODE }), () => ignore(fs.remove(file, { force: true }))).pipe(catchTag("PlatformError", (error) => fail$2(new RuntimeDirectoryError({
				operation: "StageSystemPrompt",
				message: `fx-claude-cli could not stage the system prompt for the Claude CLI (${error.message}).`
			}))));
			yield* annotateCurrentSpan({ bytes: prompt.length });
			return file;
		})
	});
})).pipe(provide$3(nodeFileSystemLayer));
//#endregion
//#region src/episode.ts
/**
* One Messages API request, served by a Claude CLI process: an "episode".
*
* The client owns the system prompt, the tools and the conversation; the CLI
* contributes subscription authentication and model access and is a
* disposable cache of the conversation. An episode:
*
* 1. takes the conversation's parked process when this request continues the
*    history that process acknowledged, and otherwise launches one and
*    imports the whole conversation;
* 2. streams the model's events to the client (`src/reply.ts`);
* 3. at a tool call, ends with `tool_use` while the CLI stays blocked on the
*    in-band `tools/call`; the client runs the tool and its next request
*    answers it on the same process;
* 4. at `result`, parks the process for the conversation's next request.
*
* The episode succeeds, fails or is interrupted; the boundary
* (`src/provider-runtime.ts`) turns that one exit into the reply's end.
*
* Ordering it depends on:
*
* - Taking a parked process and recording it as borrowed is one
*   uninterruptible step, as is launching one: an abort between them would
*   leave a process that is neither parked nor known to the episode.
* - Tools are applied on `turn` and `handoff` (the model sees them from its
*   next call on, after the tool results on a handoff); thinking only on
*   `turn`, since the CLI reads it once per user turn.
* - The CLI records each block before its `content_block_stop`, so the
*   stream is checked against that record at `message_stop`.
* - At a tool call nothing is written to the CLI, so its cached prefix stays
*   intact while the client runs the tool.
* - The process is parked before the reply ends, so it is there when the
*   client's next request arrives; on failure it is retired without waiting.
* - A limit status that arrived after the previous episode handed off is
*   checked before this one sends anything.
*/
const retireCauseForSpawn = (reason) => {
	if (reason === "thinking" || reason === "tools" || reason === "toolResultSize") return reason;
	return reason.startsWith("signature.") ? "signature" : "history";
};
const retireCauseForFailure = (cause) => {
	if (hasInterruptsOnly(cause)) return "abort";
	return exists(findErrorOption(cause), (error) => error._tag === "InactivityTimeout") ? "timeout" : "failure";
};
/** The error text of a failed `result`, as specific as the CLI was. */
const resultErrorMessage = (result) => {
	const errors = (result.errors ?? []).map(String);
	if (!(result.subtype !== "success" || result.is_error === true || typeof result.error === "string" || errors.length > 0)) return none();
	if (typeof result.error === "string") return some(result.error);
	if (typeof result.result === "string" && result.is_error === true) return some(result.result);
	if (errors.length > 0) return some(errors.join("; "));
	return some(`Claude CLI returned ${result.subtype ?? "non-success result"}`);
};
/**
* Serve one request.
*
* @returns Once the reply has ended, or the `EpisodeError` that ended it. On
*   any failure or interruption the process it was using is retired in the
*   background, never parked.
*/
const runEpisode = fn("episode", { root: true })(function* (input) {
	const config = yield* ProviderConfig;
	const pool = yield* ClaudeProcessPool;
	const directory = yield* RuntimeDirectory;
	const crypto = yield* Crypto;
	const episodeSpan = yield* currentSpan.pipe(option$1);
	const { call, reply, emit } = input;
	const messages = call.messages;
	const isUsageCreditsAllowed = usageCreditsAllowed(process.env);
	const tools = mcpToolDefinitions(call.tools);
	const signature = {
		model: call.modelId,
		prompt: call.system
	};
	yield* annotateCurrentSpan({
		conversation: call.conversation,
		model: call.modelId,
		messages: messages.length,
		tools: tools.length,
		thinking: call.thinking.kind === "enabled" ? call.thinking.effort : "disabled"
	});
	/** The process this episode holds and has not yet parked or retired. */
	const borrowed = yield* make$4(none());
	/** This request's claim on its conversation's place in the pool; none parks nothing. */
	let lease = none();
	/**
	* End the episode when the limit status says a model call was charged to
	* usage credits and the user has not allowed that. The call is paid for
	* already; ending here keeps the client's agent loop from making more.
	*/
	const checkRateLimit = fnUntraced(function* ({ info }) {
		const isCharged = isChargedToUsageCredits(info);
		yield* annotateCurrentSpan({
			"rateLimit.status": info.status ?? "unknown",
			"rateLimit.usageCredits": isCharged
		});
		if (isCharged && !isUsageCreditsAllowed) return yield* new UsageCreditsChargeError({ message: usageCreditsChargeMessage(info) });
	});
	/** Launch a process for this request; the episode holds it from then on. */
	const launchProcess = gen(function* () {
		const cliSessionId = yield* crypto.randomUUIDv4().pipe(orDie);
		const systemPromptFile = yield* directory.stageSystemPrompt(cliSessionId, launchPrompt(call.system));
		return yield* pool.launch({
			cliSessionId,
			modelId: call.modelId,
			systemPromptFile,
			cwd: process.cwd(),
			thinking: call.thinking,
			signature,
			tools,
			traceRawWire: config.traceWireDetail === "raw",
			relay: config.relay,
			relayDump: config.relayDump
		}).pipe(tap((launched) => set(borrowed, some(launched))), uninterruptible);
	});
	const factsOf = fnUntraced(function* (parked) {
		const isTurnActive = yield* parked.isTurnActive;
		const answers = toolResultsOf(deltaOf(messages)).map((result) => result.tool_use_id);
		return {
			signature: parked.signature,
			acknowledged: yield* get(parked.acknowledged),
			turn: !isTurnActive ? "ended" : (yield* parked.awaitsToolCalls(answers)) ? "awaitsTheseResults" : "awaitsOtherResults"
		};
	});
	const acquireProcess = gen(function* () {
		const parked = yield* pool.take(call.conversation).pipe(tap((taken) => gen(function* () {
			yield* set(borrowed, taken.process);
			lease = taken.lease;
			if (isSome(taken.lease)) {
				const held = taken.lease.value;
				yield* addFinalizer(() => pool.endLease(held));
			}
		})), map$3((taken) => taken.process), uninterruptible);
		let decision = decideEpisodeMode(isSome(parked) ? some(yield* factsOf(parked.value)) : none(), {
			signature,
			messages
		});
		if (decision.mode !== "spawn" && isSome(parked) && !(yield* parked.value.applyTools(tools))) decision = {
			mode: "spawn",
			reason: "tools"
		};
		if (decision.mode === "turn" && isSome(parked) && !(yield* parked.value.applyThinking(call.thinking))) decision = {
			mode: "spawn",
			reason: "thinking"
		};
		if (decision.mode !== "spawn" && isSome(parked)) {
			yield* annotateCurrentSpan({ mode: decision.mode });
			return {
				cli: parked.value,
				mode: decision
			};
		}
		const reason = decision.mode === "spawn" ? decision.reason : "noParked";
		yield* annotateCurrentSpan({
			mode: "spawn",
			spawnReason: reason
		});
		if (isSome(parked)) {
			yield* set(borrowed, none());
			yield* pool.retireInBackground(parked.value, retireCauseForSpawn(reason));
		}
		const frames = replayFrames(messages);
		const launched = yield* launchProcess;
		yield* annotateCurrentSpan({ importFrames: frames.length });
		if (!(yield* launched.importHistory(frames))) return yield* new HistoryImportError({ message: `The Claude CLI did not take the conversation's ${frames.length} messages as sent, so a fresh process could not continue it. Retry the request; if it fails again, run claude update.` });
		return {
			cli: launched,
			mode: {
				mode: "spawn",
				reason
			}
		};
	});
	const readTurn = fnUntraced(function* (cli) {
		const startedAtMillis = yield* currentTimeMillis;
		const wireCounts = /* @__PURE__ */ new Map();
		let firstTokenMillis = none();
		const annotateWire = suspend$2(() => annotateCurrentSpan({
			...Object.fromEntries([...wireCounts].map(([label, count]) => [`wire.${label}`, count])),
			...match$3(firstTokenMillis, {
				onNone: () => ({}),
				onSome: (millis) => ({ ttftMs: millis })
			})
		}));
		/**
		* The next message for this episode, or `InactivityTimeout` once the CLI
		* has written nothing to stdout for the idle timeout. Idleness is the
		* process's, not the inbox's: control traffic the reader answers itself
		* never reaches the inbox and still proves the CLI is alive.
		*/
		const takeMessage = gen(function* () {
			const limitMillis = toMillis(config.inactivityTimeout);
			while (true) {
				const quietSince = Math.max(startedAtMillis, yield* cli.lastOutputAtMillis);
				const remainingMillis = limitMillis - ((yield* currentTimeMillis) - quietSince);
				if (remainingMillis <= 0) return yield* new InactivityTimeout({ seconds: toSeconds(config.inactivityTimeout) });
				const taken = yield* take(cli.inbox).pipe(timeoutOption(millis(remainingMillis)));
				if (isSome(taken)) return taken.value;
			}
		});
		return yield* gen(function* () {
			while (true) {
				const message = yield* takeMessage;
				const label = cliMessageLabel(message);
				wireCounts.set(label, (wireCounts.get(label) ?? 0) + 1);
				if (config.traceWireDetail !== "counts" && isSome(episodeSpan)) yield* recordSpanEvent(episodeSpan.value, `wire ${label}`, message._tag === "StreamEvent" ? { event: message.event.type } : {});
				switch (message._tag) {
					case "StreamEvent": {
						const event = message.event;
						if (isNone(firstTokenMillis)) firstTokenMillis = some((yield* currentTimeMillis) - startedAtMillis);
						yield* sync(() => emit(reply.onEvent(event)));
						if (event.type !== "message_stop") continue;
						const mismatch = reply.streamMismatch();
						if (isSome(mismatch)) return yield* new StreamMismatchError({ message: `The Claude CLI's stream was inconsistent: ${mismatch.value}. Retry the request.` });
						if (reply.hasToolCall()) return { _tag: "HandedOff" };
						continue;
					}
					case "AssistantMessage": {
						const id = message.id;
						if (isSome(id)) yield* sync(() => reply.recordAssistantBlocks(id.value, message.content));
						continue;
					}
					case "RateLimit":
						yield* checkRateLimit({
							info: message.info,
							reportedAtMillis: yield* currentTimeMillis
						});
						continue;
					case "Result": {
						const failure = resultErrorMessage(message.result);
						if (isSome(failure)) return yield* new CliResultError({ message: failure.value });
						return { _tag: "TurnEnded" };
					}
					case "Other": continue;
				}
			}
		}).pipe(ensuring(annotateWire));
	});
	const release = fnUntraced(function* (cli, end) {
		const checkpoint = checkpointOf([...messages, {
			role: "assistant",
			content: reply.message().content
		}]);
		yield* set(borrowed, none());
		if (isNone(lease)) return yield* pool.retireInBackground(cli, "concurrent");
		yield* set(cli.acknowledged, some(checkpoint));
		if (end._tag === "HandedOff") return yield* pool.park(lease.value, cli, config.handoffWait);
		if (isSome(config.keepalive)) return yield* pool.park(lease.value, cli, config.keepalive.value);
		return yield* pool.retireInBackground(cli, "unparked");
	});
	return yield* gen(function* () {
		const { cli, mode } = yield* acquireProcess;
		yield* annotateCurrentSpan({
			pid: cli.pid,
			cliSession: cli.cliSessionId
		});
		if (isSome(episodeSpan)) episodeSpan.value.addLinks([{
			span: cli.span,
			attributes: {}
		}]);
		const earlierRateLimit = yield* cli.rateLimit;
		if (isSome(earlierRateLimit)) yield* checkRateLimit(earlierRateLimit.value);
		if (mode.mode === "handoff") for (const result of mode.results) yield* cli.answerToolCall(result.tool_use_id, mcpToolResultOf(result));
		else if (mode.mode === "turn") yield* cli.writeUser(mode.content);
		const end = yield* readTurn(cli);
		yield* uninterruptible(release(cli, end));
		yield* sync(() => emit(reply.finish()));
		const { usage, stop_reason } = reply.message();
		yield* annotateCurrentSpan({
			outcome: end._tag === "HandedOff" ? "toolUse" : "done",
			stopReason: stop_reason,
			"usage.input": usage.input_tokens,
			"usage.output": usage.output_tokens,
			"usage.cacheRead": usage.cache_read_input_tokens,
			"usage.cacheWrite": usage.cache_creation_input_tokens
		});
	}).pipe(scoped, onExit((exit) => gen(function* () {
		if (isSuccess(exit)) return;
		yield* annotateCurrentSpan({ outcome: hasInterruptsOnly(exit.cause) ? "aborted" : "error" });
		const held = yield* getAndSet(borrowed, none());
		if (isSome(held)) yield* pool.retireInBackground(held.value, retireCauseForFailure(exit.cause));
	})));
});
//#endregion
//#region src/reply.ts
/**
* The CLI's model stream as the reply to the client's Messages API request.
*
* The CLI streams the API's own events (`--include-partial-messages`), so
* the reply is those events with three changes:
*
* - A `tool_use` of a client tool gets back the client's name
*   (`mcp__custom-tools__shell` → `shell`). Any other `tool_use` names a
*   tool the CLI does not have; the CLI refuses it, and the client never
*   sees it. Block indexes are renumbered over what the client sees.
* - An episode is one API message for the client. When the CLI makes a
*   second model call in the same turn (after refusing such a tool), its
*   blocks continue the same message.
* - `message_delta` and `message_stop` are held until the episode ends
*   (`finish`): the stop reason and usage cover every call of the episode.
*
* Thinking passes as it came, signature included, so the client can send it
* back and a fresh process can replay it.
*
* Pure.
*/
const STOP_REASONS = /* @__PURE__ */ new Set([
	"end_turn",
	"max_tokens",
	"stop_sequence",
	"tool_use",
	"pause_turn",
	"refusal",
	"model_context_window_exceeded"
]);
const isStopReason = (value) => STOP_REASONS.has(value);
const ZERO_USAGE = {
	input_tokens: 0,
	output_tokens: 0,
	cache_read_input_tokens: 0,
	cache_creation_input_tokens: 0
};
const isArgumentObject = (value) => typeof value === "object" && value !== null && !Array.isArray(value);
/** A tool call's arguments: no deltas is `{}`, anything but a JSON object is none. */
const parsedInput = (json) => {
	if (json.trim() === "") return some({});
	try {
		const parsed = JSON.parse(json);
		return isArgumentObject(parsed) ? some(parsed) : none();
	} catch {
		return none();
	}
};
const hasVisibleText = (text) => text.trim().length > 0;
/**
* Start the reply of one episode.
*
* @param modelId - The model the process runs, named on `message_start`.
* @param toolNames - Maps the model's tool names back to the client's.
* @param fallbackId - The message id when the CLI streamed no `message_start`.
*/
function createReply(modelId, toolNames, fallbackId) {
	const built = [];
	const open = /* @__PURE__ */ new Set();
	/** The client index of each block of the current API call, by the CLI's index. */
	let indexes = /* @__PURE__ */ new Map();
	/** The client index of the blocks of the current API call, for the mismatch check. */
	let callBlocks = [];
	let callMessageId = none();
	const recorded = /* @__PURE__ */ new Map();
	let id = none();
	let hasStarted = false;
	let stopReason = "end_turn";
	let promptUsage = ZERO_USAGE;
	let outputBefore = 0;
	let outputOfCall = 0;
	const usage = () => ({
		...promptUsage,
		output_tokens: outputBefore + outputOfCall
	});
	const start = () => {
		hasStarted = true;
		return {
			type: "message_start",
			message: {
				id: getOrElse(id, () => fallbackId),
				type: "message",
				role: "assistant",
				model: modelId,
				content: [],
				stop_reason: null,
				stop_sequence: null,
				usage: usage()
			}
		};
	};
	const takeUsage = (event) => {
		if (event === void 0 || event === null) return;
		promptUsage = {
			input_tokens: event.input_tokens ?? promptUsage.input_tokens,
			output_tokens: 0,
			cache_read_input_tokens: event.cache_read_input_tokens ?? promptUsage.cache_read_input_tokens,
			cache_creation_input_tokens: event.cache_creation_input_tokens ?? promptUsage.cache_creation_input_tokens
		};
		if (event.output_tokens !== void 0 && event.output_tokens !== null) outputOfCall = event.output_tokens;
	};
	const openBlock = (event) => {
		const block = event.content_block;
		switch (block?.type) {
			case "text": return some({
				type: "text",
				text: ""
			});
			case "thinking": return some({
				type: "thinking",
				thinking: "",
				signature: ""
			});
			case "redacted_thinking": return block.data === void 0 ? none() : some({
				type: "redacted_thinking",
				data: block.data
			});
			case "tool_use": return block.id === void 0 || block.name === void 0 || !isHandoffClaudeTool(block.name) ? none() : some({
				type: "tool_use",
				id: block.id,
				name: toolNames(block.name),
				input: {}
			});
			default: return none();
		}
	};
	const builtOf = (block) => block.type === "tool_use" ? {
		type: "tool_use",
		id: block.id,
		name: block.name,
		json: ""
	} : { ...block };
	/** The delta as the client gets it, applied to the block it belongs to; none for one it does not know. */
	const applyDelta = (block, delta) => {
		if (delta.type === "text_delta" && block.type === "text" && delta.text !== void 0) {
			block.text += delta.text;
			return some({
				type: "text_delta",
				text: delta.text
			});
		}
		if (delta.type === "thinking_delta" && block.type === "thinking" && delta.thinking !== void 0) {
			block.thinking += delta.thinking;
			return some({
				type: "thinking_delta",
				thinking: delta.thinking
			});
		}
		if (delta.type === "signature_delta" && block.type === "thinking" && delta.signature !== void 0) {
			block.signature += delta.signature;
			return some({
				type: "signature_delta",
				signature: delta.signature
			});
		}
		if (delta.type === "input_json_delta" && block.type === "tool_use" && delta.partial_json !== void 0) {
			block.json += delta.partial_json;
			return some({
				type: "input_json_delta",
				partial_json: delta.partial_json
			});
		}
		return none();
	};
	const onEvent = (event) => {
		switch (event.type) {
			case "message_start":
				outputBefore += outputOfCall;
				outputOfCall = 0;
				indexes = /* @__PURE__ */ new Map();
				callBlocks = [];
				callMessageId = fromUndefinedOr(event.message?.id);
				if (isNone(id)) id = callMessageId;
				takeUsage(event.message?.usage);
				return hasStarted ? [] : [start()];
			case "content_block_start": {
				const opened = openBlock(event);
				if (isNone(opened) || event.index === void 0) return [];
				const index = built.length;
				built.push(builtOf(opened.value));
				indexes.set(event.index, index);
				callBlocks.push(index);
				open.add(index);
				return [...hasStarted ? [] : [start()], {
					type: "content_block_start",
					index,
					content_block: opened.value
				}];
			}
			case "content_block_delta": {
				const index = event.index === void 0 ? void 0 : indexes.get(event.index);
				const block = index === void 0 ? void 0 : built[index];
				if (index === void 0 || block === void 0 || event.delta === void 0) return [];
				return match$3(applyDelta(block, event.delta), {
					onNone: () => [],
					onSome: (delta) => [{
						type: "content_block_delta",
						index,
						delta
					}]
				});
			}
			case "content_block_stop": {
				const index = event.index === void 0 ? void 0 : indexes.get(event.index);
				if (index === void 0 || !open.delete(index)) return [];
				return [{
					type: "content_block_stop",
					index
				}];
			}
			case "message_delta": {
				const reason = event.delta?.stop_reason;
				if (reason !== void 0 && reason !== null) stopReason = isStopReason(reason) ? reason : "end_turn";
				takeUsage(event.usage);
				return [];
			}
			default: return [];
		}
	};
	const hasClientToolCall = () => built.some((block) => block.type === "tool_use");
	const finish = () => {
		const prefix = hasStarted ? [] : [start()];
		const closing = [...open].map((index) => ({
			type: "content_block_stop",
			index
		}));
		open.clear();
		return [
			...prefix,
			...closing,
			{
				type: "message_delta",
				delta: {
					stop_reason: finalStopReason(),
					stop_sequence: null
				},
				usage: usage()
			},
			{ type: "message_stop" }
		];
	};
	/** `tool_use` with no client tool call would send the client looking for a tool that is not there. */
	const finalStopReason = () => stopReason === "tool_use" && !hasClientToolCall() ? "end_turn" : stopReason;
	const contentBlock = (block) => block.type === "tool_use" ? {
		type: "tool_use",
		id: block.id,
		name: block.name,
		input: getOrElse(parsedInput(block.json), () => ({}))
	} : block;
	const streamMismatch = () => {
		if (isNone(callMessageId)) return none();
		const expected = (recorded.get(callMessageId.value) ?? []).filter((block) => block.type === "text" && hasVisibleText(block.text ?? "") || block.type === "tool_use" && isHandoffClaudeTool(block.name ?? ""));
		const streamed = callBlocks.flatMap((index) => {
			const block = built[index];
			return block !== void 0 && (block.type === "text" && hasVisibleText(block.text) || block.type === "tool_use") ? [block] : [];
		});
		if (expected.length > streamed.length) return some(`the stream carried ${streamed.length} of the ${expected.length} blocks the Claude CLI recorded`);
		for (const [position, record] of expected.entries()) {
			const actual = streamed[position];
			const differs = some(`block ${position + 1} (${record.type}) of the stream differs from the Claude CLI's record of it`);
			if (record.type === "text") {
				if (actual?.type !== "text" || actual.text.trim() !== (record.text ?? "").trim()) return differs;
				continue;
			}
			if (actual?.type !== "tool_use" || actual.id !== record.id || actual.name !== toolNames(record.name ?? "")) return differs;
			const input = parsedInput(actual.json);
			if (isNone(input)) return some(`the arguments of tool call ${actual.id} (${actual.name}) did not arrive as a JSON object`);
			const recordedInput = canonicalJson(record.input ?? {});
			if (canonicalJson(input.value) !== recordedInput && canonicalJson(input.value, true) !== recordedInput) return differs;
		}
		return none();
	};
	return {
		onEvent,
		recordAssistantBlocks: (messageId, content) => recorded.set(messageId, [...recorded.get(messageId) ?? [], ...content]),
		streamMismatch,
		hasToolCall: () => callBlocks.some((index) => built[index]?.type === "tool_use"),
		finish,
		message: () => ({
			id: getOrElse(id, () => fallbackId),
			type: "message",
			role: "assistant",
			model: modelId,
			content: built.map(contentBlock),
			stop_reason: finalStopReason(),
			stop_sequence: null,
			usage: usage()
		})
	};
}
//#endregion
//#region src/provider-runtime.ts
/**
* The server's Effect runtime and its boundary with the HTTP server.
*
* One runtime serves every request. It is built on the first request and
* disposed when the server stops, which ends every CLI process.
*
* `serve` runs one episode as one fiber; the client going away interrupts
* it; and its single exit becomes exactly one `EpisodeOutcome`. That holds
* when the runtime itself fails to build, in which case the episode never
* starts.
*/
/** Records that a runtime came up, and with what. */
const buildSpanLayer = effectDiscard(gen(function* () {
	const directory = yield* RuntimeDirectory;
	const config = yield* ProviderConfig;
	yield* annotateCurrentSpan({
		runtimeDirectory: directory.available ? "ready" : "unavailable",
		relay: config.relay,
		traceWire: config.traceWireDetail
	});
}).pipe(withSpan("ProviderRuntime.build", { root: true })));
/**
* Every service over the real CLI and file system, with one `ProviderConfig`
* for all of them: scenarios and benchmarks pass their own.
*/
const providerLayerWith = (configLayer) => {
	const config = fresh(configLayer);
	const cli = claudeCliLayerWithoutDependencies.pipe(provide$3(merge$2(nodeChildProcessSpawnerLayer, config)));
	const services = mergeAll(config, runtimeDirectoryLayer, claudeProcessPoolLayerWithoutDependencies.pipe(provide$3(merge$2(cli, config))), nodeCryptoLayer);
	return merge$2(services, buildSpanLayer.pipe(provide$3(services))).pipe(provideMerge(tracingLayer));
};
/** Every service over the real CLI, file system and environment. */
const providerLayer = providerLayerWith(providerConfigLayer);
/** A failure the episode does not expect (a defect, or a runtime that did not build). */
const defectError = (cause) => ({
	status: 500,
	type: "api_error",
	message: `fx-claude-cli failed to serve the request: ${pretty(cause)}`,
	shouldRetry: false
});
const outcomeOf = (exit) => {
	if (isSuccess(exit)) return {
		_tag: "Completed",
		message: exit.value
	};
	if (hasInterruptsOnly(exit.cause)) return { _tag: "Aborted" };
	const error = findErrorOption(exit.cause);
	return {
		_tag: "Failed",
		error: isSome(error) ? apiErrorOf(error.value) : defectError(exit.cause)
	};
};
/**
* Start a runtime over `layer`. The layer is built on the first request; if
* it fails, every request fails with that failure as a 500.
*/
const startProviderRuntime = (layer = providerLayer) => {
	const runtime = make$5(orDie$1(layer));
	return {
		serve: (call, messageId, emit, signal) => {
			const reply = createReply(call.modelId, createToolNameMap(call.tools.map((tool) => tool.name)), messageId);
			return runtime.runPromiseExit(runEpisode({
				call,
				reply,
				emit
			}).pipe(map$3(() => reply.message())), { signal }).then(outcomeOf);
		},
		dispose: async () => {
			await runtime.runPromise(gen(function* () {
				yield* (yield* ClaudeProcessPool).retireAll("shutdown");
			}).pipe(withSpan("ProviderRuntime.dispose", { root: true }))).catch(() => void 0);
			await runtime.dispose();
		}
	};
};
//#endregion
//#region src/messages.ts
/**
* The Anthropic Messages API, as far as this server serves it: the request a
* client sends, decoded once into `MessagesCall`, and the content blocks the
* rest of the server works in.
*
* The Messages API is the domain. A conversation's blocks go to the CLI as
* the client sent them (thinking with its signature included) and come back
* as the API streamed them, so nothing is translated twice.
*
* The API is stateless, so what a session needs comes from the request: the
* pool's conversation key is a hash of what stays fixed for one
* conversation, the system prompt and the first message.
*
* Pure.
*/
const TextBlock = Struct({
	type: Literal("text"),
	text: String$2
});
const ImageBlock = Struct({
	type: Literal("image"),
	source: Union([Struct({
		type: Literal("base64"),
		media_type: String$2,
		data: String$2
	}), Struct({
		type: Literal("url"),
		url: String$2
	})])
});
const ToolResultBlock = Struct({
	type: Literal("tool_result"),
	tool_use_id: String$2,
	content: optional(Union([String$2, ArraySchema(Union([TextBlock, ImageBlock]))])),
	is_error: optional(Boolean$1)
});
const ThinkingBlock = Struct({
	type: Literal("thinking"),
	thinking: String$2,
	signature: String$2
});
const RedactedThinkingBlock = Struct({
	type: Literal("redacted_thinking"),
	data: String$2
});
const ToolUseBlock = Struct({
	type: Literal("tool_use"),
	id: String$2,
	name: String$2,
	input: Record(String$2, Unknown)
});
const UserTurn = Struct({
	role: Literal("user"),
	content: Union([String$2, ArraySchema(Union([
		TextBlock,
		ImageBlock,
		ToolResultBlock
	]))])
});
const AssistantTurn = Struct({
	role: Literal("assistant"),
	content: Union([String$2, ArraySchema(Union([
		TextBlock,
		ThinkingBlock,
		RedactedThinkingBlock,
		ToolUseBlock
	]))])
});
const EffortLevel = Literals([
	"low",
	"medium",
	"high",
	"xhigh",
	"max"
]);
const MessagesRequestBody = Struct({
	model: String$2,
	/** Required by the API, and not used: the CLI sets the output limit of its own requests. */
	max_tokens: Number$1,
	stream: optional(Boolean$1),
	system: optional(Union([String$2, ArraySchema(TextBlock)])),
	messages: ArraySchema(Union([UserTurn, AssistantTurn])),
	tools: optional(ArraySchema(Struct({
		name: String$2,
		description: optional(String$2),
		input_schema: Record(String$2, Unknown)
	}))),
	thinking: optional(Union([
		Struct({
			type: Literal("enabled"),
			budget_tokens: Number$1,
			display: optional(Literals(["summarized", "omitted"]))
		}),
		Struct({
			type: Literal("adaptive"),
			display: optional(Literals(["summarized", "omitted"]))
		}),
		Struct({ type: Literal("disabled") })
	])),
	output_config: optional(Struct({ effort: optional(EffortLevel) }))
});
const invalid = (message) => ({
	_tag: "InvalidMessagesRequest",
	message
});
const decodeBody = decodeUnknownResult(MessagesRequestBody);
/** The effort a budget reaches on the ladder the budgets are cut from. */
const effortForBudget = (budget) => {
	if (budget >= THINKING_BUDGETS.high) return "high";
	if (budget >= THINKING_BUDGETS.medium) return "medium";
	return "low";
};
/**
* The thinking a request asks for. A budget runs budget models and its rung
* on the effort ladder runs adaptive ones; `output_config.effort` names the
* effort outright, and on its own turns thinking on at that rung's budget.
* No thinking field and no effort is the API's default: no thinking.
*/
const thinkingOf = (body) => {
	const effort = body.output_config?.effort;
	const thinking = body.thinking;
	if (thinking?.type === "disabled") return { kind: "disabled" };
	if (thinking === void 0 && effort === void 0) return { kind: "disabled" };
	const display = thinking?.display;
	const budgetTokens = thinking?.type === "enabled" ? Math.max(THINKING_BUDGETS.minimum, Math.floor(thinking.budget_tokens)) : THINKING_BUDGETS[effort === void 0 || effort === "xhigh" || effort === "max" ? "high" : effort];
	return {
		kind: "enabled",
		budgetTokens,
		effort: effort ?? (thinking?.type === "enabled" ? effortForBudget(budgetTokens) : "high"),
		display: display ?? "summarized"
	};
};
const systemOf = (system) => system === void 0 ? "" : typeof system === "string" ? system : system.map((block) => block.text).join("\n\n");
const conversationOf = (system, first) => `conversation-${createHash("sha256").update(JSON.stringify([system, first])).digest("hex").slice(0, 32)}`;
const messageOf = (turn) => turn.role === "user" ? {
	role: "user",
	content: typeof turn.content === "string" ? [{
		type: "text",
		text: turn.content
	}] : turn.content
} : {
	role: "assistant",
	content: typeof turn.content === "string" ? [{
		type: "text",
		text: turn.content
	}] : turn.content
};
/** The first `tool_result` that answers no `tool_use` of the assistant message before it. */
const unansweredResult = (messages) => {
	let called = /* @__PURE__ */ new Set();
	for (const message of messages) {
		if (message.role === "assistant") {
			called = new Set(message.content.flatMap((block) => block.type === "tool_use" ? [block.id] : []));
			continue;
		}
		for (const block of message.content) if (block.type === "tool_result" && !called.has(block.tool_use_id)) return block.tool_use_id;
	}
};
/**
* Decode a Messages API request body.
*
* @param body - The request body as JSON parsed it; unknown input.
* @returns The call, or why the request cannot be served, worded for the client.
*/
function decodeMessagesCall(body) {
	const decoded = decodeBody(body);
	if (isFailure$1(decoded)) return fail$6(invalid(`The request is not a Messages API request: ${decoded.failure.message}`));
	const request = decoded.success;
	const first = request.messages[0];
	if (first === void 0) return fail$6(invalid("messages is empty. Send at least one user message."));
	const messages = request.messages.map(messageOf);
	if (messages.at(-1)?.role !== "user") return fail$6(invalid("The last message is the assistant's. Prefilling an assistant message is not supported; end with a user message."));
	const stray = unansweredResult(messages);
	if (stray !== void 0) return fail$6(invalid(`tool_result ${stray} answers no tool_use of the assistant message before it. Send the assistant message with that tool_use before its result.`));
	const system = systemOf(request.system);
	return succeed$6({
		modelId: request.model,
		system,
		messages,
		tools: (request.tools ?? []).map((tool) => ({
			name: tool.name,
			description: tool.description ?? "",
			inputSchema: tool.input_schema
		})),
		thinking: thinkingOf(request),
		conversation: conversationOf(system, first),
		reply: request.stream === true ? "events" : "message"
	});
}
//#endregion
//#region src/server.ts
/**
* The Anthropic Messages API on loopback, served by Claude CLI processes.
*
* | Route               | Reply                                             |
* | ------------------- | ------------------------------------------------- |
* | `POST /v1/messages` | One model call; events with `stream`, else JSON   |
* | `GET /v1/models`    | The account's models, as Claude Code lists them   |
*
* A request is decoded once (`src/messages.ts`) and served by one episode
* (`src/provider-runtime.ts`). The status is chosen when the reply starts: a
* request that fails before the model streams anything gets the error's
* status and JSON body, as the API answers one; once events flow, a failure
* is an `error` event, as the API sends one mid-stream.
*
* The server listens on 127.0.0.1 only, and every route asks for the access
* token (`src/access-token.ts`) as `Authorization: Bearer <token>`. Without
* it, another local process or a web page posting to loopback could spend
* the subscription; with it, only a process that can read the owner-only
* token file can.
*/
/** A request body larger than this is refused; images are the large part. */
const MAX_BODY_BYTES = 67108864;
const errorBody = (error, requestId) => ({
	type: "error",
	error: {
		type: error.type,
		message: error.message
	},
	request_id: requestId
});
const invalidRequest = (message) => ({
	type: "invalid_request_error",
	message
});
const readBody = (request) => new Promise((resolve) => {
	const chunks = [];
	let size = 0;
	request.on("data", (chunk) => {
		size += chunk.length;
		if (size > MAX_BODY_BYTES) {
			resolve(fail$6(`The request body is larger than ${MAX_BODY_BYTES} bytes.`));
			request.destroy();
			return;
		}
		chunks.push(chunk);
	});
	request.on("end", () => resolve(succeed$6(Buffer.concat(chunks).toString("utf8"))));
	request.on("error", (error) => resolve(fail$6(error.message)));
});
const parseJson = (text) => {
	try {
		const value = JSON.parse(text);
		return succeed$6(value);
	} catch (error) {
		return fail$6(error instanceof Error ? error.message : String(error));
	}
};
const sse = (event) => `event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`;
/** Serve one `POST /v1/messages`. */
async function serveMessages(request, response, requestId, runtime, reply, note) {
	const body = await readBody(request);
	if (isFailure$1(body)) return reply(413, errorBody(invalidRequest(body.failure), requestId));
	const json = parseJson(body.success);
	if (isFailure$1(json)) return reply(400, errorBody(invalidRequest(`The body is not JSON: ${json.failure}`), requestId));
	const decoded = decodeMessagesCall(json.success);
	if (isFailure$1(decoded)) return reply(400, errorBody(invalidRequest(decoded.failure.message), requestId));
	const call = decoded.success;
	note({
		model: call.modelId,
		conversation: call.conversation,
		thinking: call.thinking.kind === "enabled" ? call.thinking.effort : "off"
	});
	/**
	* A client that hangs up before the answer ends abandons the episode. The
	* response ends with the `message_stop` event, so a client that hangs up on
	* reading it, as fx does, has the whole answer and abandons nothing.
	*/
	const abort = new AbortController();
	response.on("close", () => {
		if (!response.writableFinished) abort.abort();
	});
	const emit = (events) => {
		if (call.reply === "message" || events.length === 0) return;
		if (!response.headersSent) response.writeHead(200, {
			"content-type": "text/event-stream",
			"cache-control": "no-cache",
			"request-id": requestId
		});
		for (const event of events) {
			response.write(sse(event));
			if (event.type === "message_stop") response.end();
		}
	};
	const outcome = await runtime.serve(call, `msg_${requestId.slice(4)}`, emit, abort.signal);
	switch (outcome._tag) {
		case "Aborted": return;
		case "Completed":
			note({ stop: outcome.message.stop_reason });
			return call.reply === "message" ? reply(200, outcome.message) : void 0;
		case "Failed": {
			const { error } = outcome;
			note({
				status: error.status,
				error: error.message
			});
			if (!response.headersSent) return reply(error.status, errorBody(error, requestId), { "x-should-retry": String(error.shouldRetry) });
			response.write(sse(errorBody(error, requestId)));
			response.end();
			return;
		}
	}
}
/**
* Listen on `127.0.0.1:port` and serve Messages API calls on `runtime`.
*
* @param port - 0 picks a free port; `baseUrl` names the one chosen.
* @param log - One line per request: its id, route, status, model, conversation, stop reason and duration.
*/
function startMessagesServer(port, runtime, catalogue, log, access) {
	const sockets = /* @__PURE__ */ new Set();
	const inFlight = /* @__PURE__ */ new Set();
	const server = http.createServer((request, response) => {
		const requestId = `req_${randomUUID().replaceAll("-", "")}`;
		const startedAt = Date.now();
		const fields = {};
		const note = (more) => Object.assign(fields, more);
		const reply = (status, body, headers = {}) => {
			if (response.headersSent) return void response.end();
			response.writeHead(status, {
				"content-type": "application/json",
				"request-id": requestId,
				...headers
			}).end(JSON.stringify(body));
		};
		response.on("close", () => {
			const detail = Object.entries(fields).map(([key, value]) => `${key}=${JSON.stringify(value)}`).join(" ");
			log(`${requestId} ${request.method} ${request.url} ${response.statusCode}${response.writableFinished ? "" : " (client closed)"} ${detail} ${Date.now() - startedAt}ms`);
		});
		const path = (request.url ?? "").split("?")[0];
		const settled = (!isAuthorized(request.headers.authorization, access.token) ? Promise.resolve(reply(401, errorBody({
			type: "authentication_error",
			message: `${request.method} ${path} needs Authorization: Bearer <token>, with the token in ${access.file}. fx sends it through the claude-cli mod's auth command.`
		}, requestId))) : request.method === "POST" && path === "/v1/messages" ? serveMessages(request, response, requestId, runtime, reply, note) : request.method === "GET" && path === "/v1/models" ? catalogue.list().then((models) => reply(200, {
			data: models.map((model) => ({
				type: "model",
				id: model.id,
				display_name: model.displayName,
				created_at: "1970-01-01T00:00:00Z"
			})),
			has_more: false,
			first_id: models[0]?.id ?? null,
			last_id: models.at(-1)?.id ?? null
		})) : Promise.resolve(reply(404, errorBody({
			type: "not_found_error",
			message: `${request.method} ${path} is not served. Use POST /v1/messages or GET /v1/models.`
		}, requestId)))).catch((cause) => {
			const message = cause instanceof Error ? cause.message : String(cause);
			note({ error: message });
			reply(500, errorBody({
				type: "api_error",
				message: `The server failed to answer: ${message}`
			}, requestId));
		});
		inFlight.add(settled);
		settled.then(() => inFlight.delete(settled));
	});
	server.on("connection", (socket) => {
		sockets.add(socket);
		socket.once("close", () => sockets.delete(socket));
	});
	return new Promise((resolve, reject) => {
		server.once("error", reject);
		server.listen(port, "127.0.0.1", () => {
			const { port: chosen } = server.address();
			resolve({
				baseUrl: `http://127.0.0.1:${chosen}/v1`,
				close: async () => {
					const listening = new Promise((closed) => server.close(() => closed()));
					for (const socket of sockets) socket.destroy();
					await Promise.all([listening, ...inFlight]);
				}
			});
		});
	});
}
//#endregion
//#region src/main.ts
/**
* The one entry point, run from source as `node src/main.ts` or from the mod
* as `node fx-claude-cli.mjs`:
*
* | Arguments       | Runs                                                  |
* | --------------- | ----------------------------------------------------- |
* | `[port]`        | The server, on 127.0.0.1 (default 7878)               |
* | `fx-auth <port>`| fx's auth command (`src/fx-auth.ts`), for that port   |
*
* The model list is Claude Code's list for the account, asked on the first
* `GET /v1/models` and kept once it names a model. Restart the server after
* `claude update` to list a newer CLI's models.
*/
const DEFAULT_PORT = 7878;
/** How long one model list waits for Claude Code. */
const PROBE_TIMEOUT_MS = 3e4;
const USAGE = "usage: node src/main.ts [port] | node src/main.ts fx-auth <port>";
const decodePort = (text) => {
	const port = Number(text);
	return Number.isInteger(port) && port >= 0 && port <= 65535 ? port : void 0;
};
const decodeCommand = (args) => {
	const [first, second, ...rest] = args;
	if (first === "fx-auth") {
		const port = second === void 0 ? void 0 : decodePort(second);
		if (port === void 0 || port === 0 || rest.length > 0) return `fx-claude-cli: fx-auth takes the port the mod's base_url names, from 1 to 65535. ${USAGE}`;
		return {
			_tag: "FxAuth",
			port
		};
	}
	if (first === void 0) return {
		_tag: "Serve",
		port: DEFAULT_PORT
	};
	const port = decodePort(first);
	if (port === void 0 || second !== void 0) return `fx-claude-cli: the port must be a whole number from 0 to 65535, not ${first}. ${USAGE}`;
	return {
		_tag: "Serve",
		port
	};
};
async function serve(port) {
	let listed = [];
	const models = { list: async () => {
		if (listed.length > 0) return listed;
		listed = accountModels(await probeAccountModels(AbortSignal.timeout(PROBE_TIMEOUT_MS)));
		return listed;
	} };
	const file = accessTokenPath(process.env);
	const access = {
		token: loadAccessToken(file),
		file
	};
	const runtime = startProviderRuntime();
	const log = (line) => process.stderr.write(`${(/* @__PURE__ */ new Date()).toISOString()} ${line}\n`);
	const server = await startMessagesServer(port, runtime, models, log, access).catch(async (cause) => {
		await runtime.dispose();
		const reason = cause instanceof Error ? cause.message : String(cause);
		log(`fx-claude-cli could not listen on 127.0.0.1:${port}: ${reason}`);
		process.exit(1);
	});
	log(`fx-claude-cli serving the Messages API at ${server.baseUrl}`);
	const shutdown = async () => {
		await server.close();
		await runtime.dispose();
		process.exit(0);
	};
	process.once("SIGINT", () => void shutdown());
	process.once("SIGTERM", () => void shutdown());
}
const command = decodeCommand(process.argv.slice(2));
if (typeof command === "string") {
	process.stderr.write(`${command}\n`);
	process.exit(2);
}
switch (command._tag) {
	case "Serve":
		await serve(command.port);
		break;
	case "FxAuth": try {
		const token = await fxAuth(process.argv[1], command.port, process.env, Math.floor(Date.now() / 1e3));
		process.stdout.write(`${JSON.stringify(token)}\n`);
	} catch (cause) {
		process.stderr.write(`${cause instanceof Error ? cause.message : String(cause)}\n`);
		process.exit(1);
	}
}
//#endregion
export {};
