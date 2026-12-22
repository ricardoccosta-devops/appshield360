import type { Severity } from '../types/security';

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const normalized = severity.toLowerCase();
  const cls =
    normalized === 'critical'
      ? 'badge-critical'
      : normalized === 'high'
        ? 'badge-high'
        : normalized === 'medium'
          ? 'badge-medium'
          : normalized === 'low'
            ? 'badge-low'
            : 'badge-info';

  return <span className={`badge ${cls}`}>{severity}</span>;
}

export function GradeBadge({ grade }: { grade: string }) {
  const colorMap: Record<string, string> = {
    A: '#22c55e',
    B: '#38bdf8',
    C: '#eab308',
    D: '#f97316',
    F: '#ef4444',
  };
  const color = colorMap[grade] || '#94a3b8';

  return (
    <div
      className="grade-box"
      style={{
        border: `2px solid ${color}`,
        color,
        background: `${color}18`,
      }}
    >
      {grade}
    </div>
  );
}
