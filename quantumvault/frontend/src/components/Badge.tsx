import type { ReactNode } from 'react';

type BadgeVariant = 'implemented' | 'critical' | 'pending' | 'demo';

const variants: Record<BadgeVariant, string> = {
  implemented: 'border-[#D5DFD0] bg-[#F2F6F0] text-[#2F4F2F]',
  critical: 'border-[#E5C9C9] bg-[#FAF2F2] text-[#8B2E2E]',
  pending: 'border-[#E3D8C3] bg-[#F9F6EE] text-[#8A6D3B]',
  demo: 'border-[#E5E5DF] bg-[#F8F8F5] text-[#555650]',
};

export function Badge({ variant, children }: { variant: BadgeVariant; children: ReactNode }) {
  return <span className={`inline-flex items-center rounded-sm border px-2 py-1 font-mono text-[10px] uppercase tracking-wide ${variants[variant]}`}>{children}</span>;
}
