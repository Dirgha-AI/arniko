/**
 * A small RFC 4180 reader, so the CSV tests read the report the way a spreadsheet
 * would instead of pattern-matching the text they just wrote.
 *
 * It handles quoted fields, doubled quotes and embedded newlines, which is the
 * whole of the format. A test that counts commas instead would pass on a report
 * with a broken quote.
 */

export interface CsvTable {
  header: string[];
  records: string[][];
}

export function csvRows(text: string): CsvTable {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let quoted = false;
  let index = 0;

  const endField = (): void => {
    row.push(field);
    field = '';
  };
  const endRow = (): void => {
    endField();
    rows.push(row);
    row = [];
  };

  while (index < text.length) {
    const character = text[index] as string;
    if (quoted) {
      if (character === '"') {
        if (text[index + 1] === '"') {
          field += '"';
          index += 2;
          continue;
        }
        quoted = false;
        index += 1;
        continue;
      }
      field += character;
      index += 1;
      continue;
    }
    if (character === '"' && field.length === 0) {
      quoted = true;
      index += 1;
      continue;
    }
    if (character === ',') {
      endField();
      index += 1;
      continue;
    }
    if (character === '\r' && text[index + 1] === '\n') {
      endRow();
      index += 2;
      continue;
    }
    if (character === '\n') {
      endRow();
      index += 1;
      continue;
    }
    field += character;
    index += 1;
  }
  if (field.length > 0 || row.length > 0) endRow();

  const [header = [], ...records] = rows;
  return { header, records };
}
