export interface BinaryMetadata { format: "elf" | "pe" | "unknown"; status: "partial" | "unsupported"; fields: Record<string, string | number>; diagnostics: string[]; }
/** Bounded header-only inspection; never executes input and never establishes full coverage. */
export function inspectBinaryHeader(data: Uint8Array): BinaryMetadata {
  const b=Buffer.from(data.buffer,data.byteOffset,Math.min(data.byteLength,4096));
  if (b.length >= 4 && b.subarray(0,4).equals(Buffer.from([0x7f,0x45,0x4c,0x46]))) {
    if (b.length < 20 || ![1,2].includes(b[4]) || ![1,2].includes(b[5])) return {format:"elf",status:"partial",fields:{},diagnostics:["Incomplete or invalid ELF identification header."]};
    const machine=b[5]===1 ? b.readUInt16LE(18) : b.readUInt16BE(18);
    return {format:"elf",status:"partial",fields:{bits:b[4]===1?32:64,byteOrder:b[5]===1?"little":"big",machine},diagnostics:["Header only; sections and debug information not inspected."]};
  }
  if (b.length >= 2 && b[0]===0x4d && b[1]===0x5a) {
    if (b.length<64) return {format:"pe",status:"partial",fields:{},diagnostics:["Truncated DOS header."]};
    const offset=b.readUInt32LE(60); if(offset>b.length-24 || b.readUInt32LE(offset)!==0x00004550) return {format:"pe",status:"partial",fields:{},diagnostics:["PE signature unavailable or invalid within header budget."]};
    return {format:"pe",status:"partial",fields:{machine:b.readUInt16LE(offset+4),sections:b.readUInt16LE(offset+6)},diagnostics:["Header only; sections and debug information not inspected."]};
  }
  return {format:"unknown",status:"unsupported",fields:{},diagnostics:["Unsupported binary header."]};
}
