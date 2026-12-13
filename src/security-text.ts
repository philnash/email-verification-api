export function containsAsciiWhitespaceOrControl(value: string): boolean {
  for (const character of value) {
    const codeUnit = character.charCodeAt(0);
    if (codeUnit <= 0x20 || codeUnit === 0x7f) return true;
  }
  return false;
}
