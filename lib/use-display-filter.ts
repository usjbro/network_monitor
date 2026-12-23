'use client';
// KAN-422 stage 6: the `display <expression>` filter and its error, moved
// out of app/page.tsx unchanged. UI state, not data layer state: it only
// decides which rows the Sockets and Packets tabs show.
import { useCallback, useState } from 'react';
import { compileDisplayFilter, type CompiledDisplayFilter } from './display-filter';

export type DisplayFilter = { expression: string; predicate: CompiledDisplayFilter };

export function useDisplayFilter() {
  const [displayFilter, setDisplayFilter] = useState<DisplayFilter | null>(null);
  const [displayFilterError, setDisplayFilterError] = useState<string | null>(null);

  const applyDisplayFilter = useCallback((expression: string) => {
    const result = compileDisplayFilter(expression);
    if (result.ok) {
      setDisplayFilter({ expression, predicate: result.predicate });
      setDisplayFilterError(null);
    } else {
      setDisplayFilterError(`Display filter error: ${result.error.message} at token "${result.error.token}" (character ${result.error.position + 1}).`);
    }
  }, []);

  const clearDisplayFilter = useCallback(() => {
    setDisplayFilter(null);
    setDisplayFilterError(null);
  }, []);

  return { displayFilter, displayFilterError, applyDisplayFilter, clearDisplayFilter };
}
