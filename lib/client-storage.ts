'use client';

import { useSyncExternalStore } from 'react';

const listeners = new Set<() => void>();

function emitStorageChange() {
  listeners.forEach((listener) => listener());
}

function subscribeToStorage(callback: () => void) {
  listeners.add(callback);
  if (typeof window !== 'undefined') {
    window.addEventListener('storage', callback);
  }
  return () => {
    listeners.delete(callback);
    if (typeof window !== 'undefined') {
      window.removeEventListener('storage', callback);
    }
  };
}

const emptySubscribe = () => () => {};

/**
 * Returns false during SSR and initial hydration pass, then true on client.
 * Prevents React hydration mismatches without triggering setState in useEffect.
 */
export function useIsHydrated(): boolean {
  return useSyncExternalStore(
    emptySubscribe,
    () => true,
    () => false
  );
}

/**
 * Hydration-safe subscription to localStorage string values.
 * Server snapshot and initial hydration snapshot always return null.
 */
export function useLocalStorageString(key: string): string | null {
  return useSyncExternalStore(
    subscribeToStorage,
    () => {
      try {
        return window.localStorage.getItem(key);
      } catch {
        return null;
      }
    },
    () => null
  );
}

/**
 * Hydration-safe subscription to sessionStorage string values.
 * Server snapshot and initial hydration snapshot always return null.
 */
export function useSessionStorageString(key: string): string | null {
  return useSyncExternalStore(
    subscribeToStorage,
    () => {
      try {
        return window.sessionStorage.getItem(key);
      } catch {
        return null;
      }
    },
    () => null
  );
}

export function setLocalStorageItem(key: string, value: string | null) {
  try {
    if (value === null) {
      window.localStorage.removeItem(key);
    } else {
      window.localStorage.setItem(key, value);
    }
  } catch {
    // Ignore storage quota or sandbox errors
  }
  emitStorageChange();
}

export function setSessionStorageItem(key: string, value: string | null) {
  try {
    if (value === null) {
      window.sessionStorage.removeItem(key);
    } else {
      window.sessionStorage.setItem(key, value);
    }
  } catch {
    // Ignore storage quota or sandbox errors
  }
  emitStorageChange();
}
