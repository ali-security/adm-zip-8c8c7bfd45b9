"use strict";

const { expect } = require("chai");
const os = require("os");
const pth = require("path");
const Zip = require("../adm-zip");

// Regression test for CVE-2026-39244:
// adm-zip allocated the entry output buffer from the attacker-declared
// uncompressed size (central-directory / local-header size field) before any
// validation. A tiny crafted archive could declare a ~4 GB size and force a
// matching Buffer.alloc, OOM-killing the process. The allocation must be bound
// by the data actually present in the archive, not by the declared size.

const u16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16LE(n >>> 0);
    return b;
};
const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0);
    return b;
};

// Build a single-entry zip that declares `declaredSize` uncompressed bytes while
// only carrying `content` bytes of (crc-invalid) payload.
function craftBomb(declaredSize, method, content) {
    const name = Buffer.from("a");
    const crc = 0; // deliberately wrong: alloc used to happen before the crc check
    const lfh = Buffer.concat([
        u32(0x04034b50),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        name,
        content
    ]);
    const cd = Buffer.concat([
        u32(0x02014b50),
        u16(20),
        u16(20),
        u16(0),
        u16(method),
        u16(0),
        u16(0),
        u32(crc),
        u32(content.length),
        u32(declaredSize),
        u16(name.length),
        u16(0),
        u16(0),
        u16(0),
        u16(0),
        u32(0),
        u32(0),
        name
    ]);
    const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cd.length), u32(lfh.length), u16(0)]);
    return Buffer.concat([lfh, cd, eocd]);
}

describe("decompression bomb (declared size) - CVE-2026-39244", () => {
    const DECLARED = 3 * 1024 * 1024 * 1024; // ~3 GB, far above any plausible RSS budget

    it("does not allocate the declared size for a STORED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 0 /* STORED */, Buffer.from("A")));
        const before = process.memoryUsage().rss;
        // invalid crc -> must throw, but crucially without committing gigabytes
        expect(() => zip.getEntries()[0].getData()).to.throw(/CRC32/);
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("does not allocate the declared size for a DEFLATED entry", () => {
        const zip = new Zip(craftBomb(DECLARED, 8 /* DEFLATED */, Buffer.from([0x00])));
        const before = process.memoryUsage().rss;
        // bogus deflate stream / crc -> must throw without a huge eager allocation
        expect(() => zip.getEntries()[0].getData()).to.throw();
        const grewMB = (process.memoryUsage().rss - before) / (1024 * 1024);
        expect(grewMB, "RSS growth must stay bounded by real data, not declared size").to.be.below(256);
    });

    it("still reads a legitimate STORED entry", () => {
        const zip = new Zip();
        zip.addFile("s.bin", Buffer.from([1, 2, 3, 4, 5]));
        const round = new Zip(zip.toBuffer());
        expect([...round.readFile("s.bin")]).to.eql([1, 2, 3, 4, 5]);
    });

    it("still reads a legitimate DEFLATED entry", () => {
        const zip = new Zip();
        const payload = Buffer.from("hello world ".repeat(5000));
        zip.addFile("d.txt", payload);
        const round = new Zip(zip.toBuffer());
        expect(round.readFile("d.txt").equals(payload)).to.equal(true);
    });

    // Deterministic variant of the checks above: instead of sampling RSS (which a
    // lazily-committed allocation may not move), record every Buffer.alloc request
    // made while each public read API processes the crafted archive. The declared
    // size is the 0xFFFFFFFF value used by the public proof of concept.
    describe("no Buffer.alloc sized from the declared uncompressed size", () => {
        const POC_DECLARED = 0xffffffff;
        const LIMIT = 16 * 1024 * 1024; // far above the real data, far below the declared size
        const target = pth.join(os.tmpdir(), "adm-zip-cve-2026-39244-never-written");

        // Runs `fn` while recording the largest Buffer.alloc request. Oversized
        // requests are refused (so the unpatched code fails fast instead of
        // exhausting memory) and reported through the returned `largest` value.
        function largestAllocDuring(fn) {
            const realAlloc = Buffer.alloc;
            const result = { largest: 0, error: null };
            Buffer.alloc = function (size) {
                if (size > result.largest) result.largest = size;
                if (size >= LIMIT) {
                    throw new Error(`oversized Buffer.alloc(${size}) from declared entry size`);
                }
                return realAlloc.apply(Buffer, arguments);
            };
            try {
                fn();
            } catch (err) {
                result.error = err;
            } finally {
                Buffer.alloc = realAlloc;
            }
            return result;
        }

        const vectors = [
            ["entry.getData()", (zip) => zip.getEntries()[0].getData()],
            ["entry.getDataAsync()", (zip) => zip.getEntries()[0].getDataAsync(() => {})],
            ["readFile()", (zip) => zip.readFile("a")],
            ["readAsText()", (zip) => zip.readAsText("a")],
            ["test()", (zip) => expect(zip.test()).to.equal(false)],
            ["extractEntryTo()", (zip) => zip.extractEntryTo("a", target, false, true)],
            ["extractAllTo()", (zip) => zip.extractAllTo(target, true)]
        ];

        for (const [label, run] of vectors) {
            it(`${label} on a STORED entry`, () => {
                const zip = new Zip(craftBomb(POC_DECLARED, 0 /* STORED */, Buffer.from("A")));
                const result = largestAllocDuring(() => run(zip));
                expect(result.largest, "allocation must be bound by the real data").to.be.below(LIMIT);
                if (result.error) expect(result.error.message).to.match(/CRC32/);
            });
        }

        // The async DEFLATED path is left out: a corrupt deflate stream there is
        // reported through the zlib stream error event, not this allocation.
        for (const [label, run] of vectors.filter(([l]) => l !== "entry.getDataAsync()")) {
            it(`${label} on a DEFLATED entry`, () => {
                const zip = new Zip(craftBomb(POC_DECLARED, 8 /* DEFLATED */, Buffer.from([0x00])));
                const result = largestAllocDuring(() => run(zip));
                expect(result.largest, "allocation must be bound by the real data").to.be.below(LIMIT);
                if (result.error) expect(result.error.message).to.not.match(/oversized Buffer\.alloc/);
            });
        }
    });
});
