// KAN-422 stage 6: the command bar's parsing rules, moved out of the page
// unchanged. Routing is case-insensitive; a BPF filter and a capture path
// keep their case; a malformed capture option sends nothing.
import { describe, expect, it } from 'vitest';
import { parseCommand } from '@/lib/command-bar';

describe('parseCommand', () => {
  it('keeps the case of a capture filter, and filter clear sends an empty filter', () => {
    expect(parseCommand('filter host Example.com')).toEqual({ kind: 'capture-filter', filter: 'host Example.com' });
    expect(parseCommand('FILTER clear')).toEqual({ kind: 'capture-filter', filter: '' });
  });

  it('keeps the case of a capture path and reads its options in any case', () => {
    expect(parseCommand('capture /Users/Me/Run1.pcapng RING size 10 autostop totalsize 5')).toEqual({
      kind: 'capture-start',
      path: '/Users/Me/Run1.pcapng',
      ring: { mode: 'size', threshold: 10 },
      autostop: { mode: 'totalSize', threshold: 5 },
    });
    expect(parseCommand('capture /x')).toEqual({ kind: 'capture-start', path: '/x', ring: undefined, autostop: undefined });
    expect(parseCommand('capture stop')).toEqual({ kind: 'capture-stop' });
  });

  it('refuses a malformed capture option instead of dropping it', () => {
    expect(parseCommand('capture /x ring size 0')).toBeNull();
    expect(parseCommand('capture /x autostop size 5')).toBeNull();
  });

  it('routes tabs, layers and themes', () => {
    expect(parseCommand('dash')).toEqual({ kind: 'tab', tab: 'dashboard' });
    expect(parseCommand('sockets')).toEqual({ kind: 'tab', tab: 'connections' });
    expect(parseCommand('iograph')).toEqual({ kind: 'tab', tab: 'io' });
    expect(parseCommand('layer 4')).toEqual({ kind: 'layer', num: 4 });
    expect(parseCommand('layer 8')).toBeNull();
    expect(parseCommand('theme matrix')).toEqual({ kind: 'theme', theme: 'matrix' });
    expect(parseCommand('theme nope')).toBeNull();
  });

  it('reads the enrichment, snaplen, buffer and display forms', () => {
    expect(parseCommand('enrich background on')).toEqual({ kind: 'enrich', action: 'enable_background' });
    expect(parseCommand('enrich on')).toEqual({ kind: 'enrich', action: 'enable' });
    expect(parseCommand('snaplen full')).toEqual({ kind: 'snaplen', bytes: 65535 });
    expect(parseCommand('snaplen 0')).toBeNull();
    expect(parseCommand('buffer packets 200')).toEqual({ kind: 'buffer', target: 'packets', n: 200 });
    expect(parseCommand('buffer packets 0')).toBeNull();
    expect(parseCommand('buffer flows 10')).toBeNull();
    expect(parseCommand('display clear')).toEqual({ kind: 'display-clear' });
    expect(parseCommand('display ip.addr == 10.0.0.1')).toEqual({ kind: 'display', expression: 'ip.addr == 10.0.0.1' });
    expect(parseCommand('iface list')).toEqual({ kind: 'iface-list' });
    expect(parseCommand('iface EN0')).toEqual({ kind: 'iface', name: 'en0' });
    expect(parseCommand('brew')).toEqual({ kind: 'install' });
    expect(parseCommand('geoip clear')).toEqual({ kind: 'geoip', action: 'clear' });
    expect(parseCommand('frobnicate')).toBeNull();
  });

  it('built-in object property names are not commands', () => {
    for (const word of ['constructor', '__proto__', 'toString', 'hasOwnProperty']) {
      expect(parseCommand(word)).toBeNull();
      expect(parseCommand(`enrich ${word}`)).toBeNull();
      expect(parseCommand(`theme ${word.toLowerCase()}`)).toBeNull();
    }
  });
});
