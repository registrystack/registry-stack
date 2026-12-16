export function reviewStatusLabel(value) {
  if (!value) return undefined;
  if (value === 'unreviewed') return 'No source review recorded';
  // Unquoted YAML dates arrive at midnight UTC, independent of the build host.
  const day = value instanceof Date ? value.toISOString().slice(0, 10) : value;
  return `Last reviewed ${day}`;
}
