export function shipping(total, country) {
  if (total >= 100) return 0;
  const rate = country === "BR" ? 10 : 25;
  return rate;
}
