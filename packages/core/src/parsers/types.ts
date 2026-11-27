/**
 * A string value whose syntactic role (the name it is assigned to) was
 * confirmed by a parser. Offsets are absolute positions in the input and
 * delimit the raw source text of the value (without quotes).
 */
export interface AssignedLiteral {
  name: string;
  /** Cooked value (escape sequences resolved). */
  value: string;
  start: number;
  end: number;
  /** YAML plain scalar (unquoted). */
  yamlPlain?: boolean;
}
