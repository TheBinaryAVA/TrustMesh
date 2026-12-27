export function cn(...classes: (string | false | null | undefined)[]): string {
  return classes.filter(Boolean).join(" ");
}

export function truncateHash(hash: string | null | undefined, start = 8, end = 6): string {
  if (!hash) return "—";
  if (hash.length <= start + end + 3) return hash;
  return `${hash.slice(0, start)}…${hash.slice(-end)}`;
}

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function humanize(value: string): string {
  return value
    .replace(/_/g, " ")
    .replace(/\./g, " · ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export function trustColor(score: number): string {
  if (score >= 78) return "text-emerald-700 dark:text-emerald-400";
  if (score >= 55) return "text-blue-700 dark:text-blue-400";
  if (score >= 35) return "text-amber-700 dark:text-amber-400";
  return "text-red-700 dark:text-red-400";
}

export function trustBarColor(score: number): string {
  if (score >= 78) return "bg-emerald-600 dark:bg-emerald-500";
  if (score >= 55) return "bg-blue-600 dark:bg-blue-500";
  if (score >= 35) return "bg-amber-500";
  return "bg-red-600 dark:bg-red-500";
}

