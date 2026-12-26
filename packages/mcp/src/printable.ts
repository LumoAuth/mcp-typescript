/**
 * A value that a client chose (a tool name, for example), for one line of a
 * log: control and direction characters are escaped, so that the value cannot
 * start a line of its own, and a long value is cut.
 */
export function printable(value: unknown, max = 200): string {
    const text = String(value);
    const shown = text.length > max ? `${text.slice(0, max)}…` : text;
    return shown.replace(
        /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u2028-\u202e\u2066-\u2069]/g,
        (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`,
    );
}
