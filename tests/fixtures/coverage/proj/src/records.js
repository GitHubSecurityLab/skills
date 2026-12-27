// A named helper before a class whose methods Istanbul names
// "(anonymous_<n>)", and two functions named trim.
function limit(n) {
  return n > 8 ? 8 : n;
}

class Records {
  constructor(buf) {
    this.buf = buf;
  }

  split() {
    const fields = this.buf.toString("latin1").split(";");
    if (fields.length > limit(fields.length)) {
      return [];
    }
    return fields.map((f) => f.trim());
  }

  header() {
    const first = this.split()[0];
    return first ? first.toUpperCase() : "";
  }
}

function load(buf) {
  function trim(field) {
    return field.replace(/^"/, "");
  }
  const fields = new Records(buf).split().map(trim);
  if (fields.length > 5) {
    return fields.slice(0, 5);
  }
  return fields;
}

function trim(text) {
  return text ? text.trim() : "";
}

module.exports = { Records, load, trim };
