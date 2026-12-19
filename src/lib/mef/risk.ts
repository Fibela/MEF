import type { RiskLevel, TrafficLight } from './types';

const ORDER: Record<RiskLevel, number> = { low: 0, medium: 1, high: 2, critical: 3 };

export function maxRisk(levels: Iterable<RiskLevel>): RiskLevel {
  let best: RiskLevel = 'low';
  for (const l of levels) if (ORDER[l] > ORDER[best]) best = l;
  return best;
}

export function riskToLight(risk: RiskLevel): TrafficLight {
  if (risk === 'low') return 'green';
  if (risk === 'medium') return 'yellow';
  return 'red';
}
