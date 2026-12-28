/**
 * Yields newline-delimited messages from a stream. node:readline is not used because it also splits
 * on U+2028 and U+2029, which may appear unescaped inside JSON strings.
 */
export async function* lines(stream) {
  let buffer = '';
  for await (const chunk of stream.setEncoding('utf8')) {
    const parts = (buffer + chunk).split('\n');
    buffer = parts.pop();
    for (const part of parts) if (part.trim()) yield part;
  }
  if (buffer.trim()) yield buffer;
}
