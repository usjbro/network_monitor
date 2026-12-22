'use client';
// KAN-331: a polite live region for the dashboard editor. Each announce()
// replaces the text; a repeated message is still read because the key changes.
import React, { useCallback, useState } from 'react';

export function useAnnouncer(): { message: { text: string; n: number }; announce: (text: string) => void } {
  const [message, setMessage] = useState({ text: '', n: 0 });
  const announce = useCallback((text: string) => setMessage((m) => ({ text, n: m.n + 1 })), []);
  return { message, announce };
}

export function Announcer({ message }: { message: { text: string; n: number } }) {
  return (
    <div aria-live="polite" role="status" className="sr-only">
      <span key={message.n}>{message.text}</span>
    </div>
  );
}
