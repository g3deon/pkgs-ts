/**
 * Every value class is made only by this package's functions: a hand-made `new Grant()` would hold
 * no state, and a value that holds none must not be able to pass for one. The factory of each class
 * opens the gate around its own `new`; a constructor called from anywhere else finds it closed.
 */
let open = false;

export function opened(): boolean {
  return open;
}

export function construct<T>(make: () => T): T {
  open = true;
  try {
    return make();
  } finally {
    open = false;
  }
}

export function refuseConstruction(): never {
  throw new TypeError("not constructible: use the functions of @g3deon/permissions");
}
