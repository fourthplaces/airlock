// Static Purity Fence for Rust handlers.rs (bans non-determinism, I/O, unsafe, global muts)
const FORBIDDEN = [
  { re: /\bstd::fs\b/, label: 'std::fs' },
  { re: /\bstd::net\b/, label: 'std::net' },
  { re: /\bstd::time\b/, label: 'std::time' },
  { re: /\bSystemTime\b/, label: 'SystemTime' },
  { re: /\bInstant\b/, label: 'Instant' },
  { re: /\bstd::env\b/, label: 'std::env' },
  { re: /\bstd::process\b/, label: 'std::process' },
  { re: /\bthread_rng\b/, label: 'thread_rng' },
  { re: /\bunsafe\b/, label: 'unsafe' },
  { re: /\bstatic\s+mut\b/, label: 'static mut' },
  { re: /\bstd::thread\b/, label: 'std::thread' }
];

export function checkRustPurity(src, file = 'handlers.rs') {
  const errors = [];
  const lines = src.split('\n');
  lines.forEach((line, idx) => {
    const code = line.replace(/\/\/.*$/, '');
    for (const { re, label } of FORBIDDEN) {
      if (re.test(code)) {
        errors.push(`PURITY_VIOLATION (${file}:${idx + 1}): Forbidden non-deterministic/I/O construct '${label}' in pure handler`);
      }
    }
  });
  return { ok: errors.length === 0, errors };
}
