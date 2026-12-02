"use strict";

// Regression test for CVE-2026-76845 (GHSA-vwc7-r8mq-g2x9):
// sanitize() only proves that an entry's textual path stays under the
// extraction root. When a path component that already exists inside the root
// is a symlink (or a Windows junction) pointing elsewhere, writeFileTo() /
// makeDir() followed it and wrote outside the root - no "../" needed in the
// archive. extractAllTo(), extractAllToAsync() and extractEntryTo() must now
// refuse to write through such a link.

const assert = require("assert");
const fs = require("fs");
const os = require("os");
const pth = require("path");
const rimraf = require("rimraf");
const Zip = require("../adm-zip");

const IN_THE_WAY = /There is a file in the way/;
const isWin = process.platform === "win32";

describe("ADM-ZIP - extraction through a pre-existing symlink (CVE-2026-76845)", () => {
    const bases = [];

    // fresh <tmp>/<unique>/{target,outside}: `target` is the extraction root,
    // `outside` is where an attacker-planted link points to
    function layout() {
        const base = pth.join(os.tmpdir(), "adm-zip-cve-2026-76845-" + process.pid + "-" + Date.now() + "-" + bases.length);
        bases.push(base);
        const target = pth.join(base, "target");
        const outside = pth.join(base, "outside");
        fs.mkdirSync(target, { recursive: true });
        fs.mkdirSync(outside, { recursive: true });
        return { base: base, target: target, outside: outside };
    }

    // creating links on Windows may need privileges: skip there instead of failing
    function makeLink(ctx, linkTarget, linkPath, type) {
        try {
            fs.symlinkSync(linkTarget, linkPath, type);
        } catch (e) {
            if (isWin && (e.code === "EPERM" || e.code === "EACCES")) ctx.skip();
            throw e;
        }
    }

    // directory link: a junction on Windows (no privilege needed), a symlink elsewhere
    function dirLink(ctx, linkTarget, linkPath) {
        makeLink(ctx, pth.resolve(linkTarget), linkPath, "junction");
    }

    function fileLink(ctx, linkTarget, linkPath) {
        makeLink(ctx, pth.resolve(linkTarget), linkPath, "file");
    }

    function archive(entries) {
        const zip = new Zip();
        entries.forEach((name) => zip.addFile(name, name.slice(-1) === "/" ? null : Buffer.from("PWNED")));
        return new Zip(zip.toBuffer());
    }

    function listing(dir) {
        return fs.readdirSync(dir).sort();
    }

    after(() => {
        bases.forEach((base) => rimraf.sync(base));
    });

    describe("extractAllTo()", () => {
        it("does not write a file through a symlinked directory inside the target", function () {
            const p = layout();
            dirLink(this, p.outside, pth.join(p.target, "evil"));

            assert.throws(() => archive(["evil/pwned.txt"]).extractAllTo(p.target, false), IN_THE_WAY);
            assert.throws(() => archive(["evil/pwned.txt"]).extractAllTo(p.target, true), IN_THE_WAY);
            assert.deepStrictEqual(listing(p.outside), []);
        });

        it("does not write through a symlinked directory nested deeper in the target", function () {
            const p = layout();
            fs.mkdirSync(pth.join(p.target, "a", "b"), { recursive: true });
            dirLink(this, p.outside, pth.join(p.target, "a", "b", "evil"));

            assert.throws(() => archive(["a/b/evil/c/pwned.txt"]).extractAllTo(p.target, true), IN_THE_WAY);
            assert.deepStrictEqual(listing(p.outside), []);
        });

        it("does not create a directory entry through a symlinked directory inside the target", function () {
            const p = layout();
            dirLink(this, p.outside, pth.join(p.target, "evil"));

            assert.throws(() => archive(["evil/sub/"]).extractAllTo(p.target, true), IN_THE_WAY);
            assert.deepStrictEqual(listing(p.outside), []);
        });

        it("does not overwrite the file a symlinked entry path points to", function () {
            const p = layout();
            const victim = pth.join(p.outside, "victim.txt");
            fs.writeFileSync(victim, "ORIGINAL");
            fileLink(this, victim, pth.join(p.target, "victim.txt"));

            assert.throws(() => archive(["victim.txt"]).extractAllTo(p.target, true), IN_THE_WAY);
            assert.strictEqual(fs.readFileSync(victim, "utf8"), "ORIGINAL");
        });

        it("does not create the file a dangling symlinked entry path points to, even without overwrite", function () {
            const p = layout();
            const victim = pth.join(p.outside, "created.txt");
            fileLink(this, victim, pth.join(p.target, "created.txt"));

            assert.throws(() => archive(["created.txt"]).extractAllTo(p.target, false), IN_THE_WAY);
            assert.strictEqual(fs.existsSync(victim), false);
            assert.deepStrictEqual(listing(p.outside), []);
        });

        it("still extracts when a symlink inside the target is not on any entry's path", function () {
            const p = layout();
            dirLink(this, p.outside, pth.join(p.target, "other"));

            archive(["safe/", "safe/file.txt", "top.txt"]).extractAllTo(p.target, true);
            assert.strictEqual(fs.readFileSync(pth.join(p.target, "safe", "file.txt"), "utf8"), "PWNED");
            assert.strictEqual(fs.readFileSync(pth.join(p.target, "top.txt"), "utf8"), "PWNED");
            assert.deepStrictEqual(listing(p.outside), []);
        });

        it("still extracts into a target that is itself reached through a symlink", function () {
            const p = layout();
            const root = pth.join(p.base, "root-link");
            dirLink(this, p.target, root);

            archive(["dir/file.txt"]).extractAllTo(root, true);
            assert.strictEqual(fs.readFileSync(pth.join(p.target, "dir", "file.txt"), "utf8"), "PWNED");
        });
    });

    describe("extractEntryTo()", () => {
        it("does not write a single file through a symlinked directory inside the target", function () {
            const p = layout();
            dirLink(this, p.outside, pth.join(p.target, "evil"));

            assert.throws(() => archive(["evil/pwned.txt"]).extractEntryTo("evil/pwned.txt", p.target, true, true), IN_THE_WAY);
            assert.throws(() => archive(["evil/pwned.txt"]).extractEntryTo("evil/pwned.txt", p.target, true, false), IN_THE_WAY);
            assert.deepStrictEqual(listing(p.outside), []);
        });

        it("does not overwrite the file a symlinked target path points to", function () {
            const p = layout();
            const victim = pth.join(p.outside, "victim.txt");
            fs.writeFileSync(victim, "ORIGINAL");
            fileLink(this, victim, pth.join(p.target, "victim.txt"));

            // maintainEntryPath=false: the basename lands directly on the link
            assert.throws(() => archive(["dir/victim.txt"]).extractEntryTo("dir/victim.txt", p.target, false, true), IN_THE_WAY);
            // outFileName pointing at the link
            assert.throws(() => archive(["x.txt"]).extractEntryTo("x.txt", p.target, true, true, false, "victim.txt"), IN_THE_WAY);
            assert.strictEqual(fs.readFileSync(victim, "utf8"), "ORIGINAL");
        });

        it("does not write the children of a directory entry through a symlinked directory", function () {
            const p = layout();
            dirLink(this, p.outside, pth.join(p.target, "evil"));

            assert.throws(() => archive(["evil/", "evil/pwned.txt"]).extractEntryTo("evil/", p.target, true, true), IN_THE_WAY);
            assert.deepStrictEqual(listing(p.outside), []);
        });

        it("still extracts a single entry when no link is in the way", function () {
            const p = layout();
            assert.strictEqual(archive(["dir/file.txt"]).extractEntryTo("dir/file.txt", p.target, true, true), true);
            assert.strictEqual(fs.readFileSync(pth.join(p.target, "dir", "file.txt"), "utf8"), "PWNED");
        });
    });

    describe("extractAllToAsync()", () => {
        it("rejects instead of writing a file through a symlinked directory inside the target", function () {
            const p = layout();
            dirLink(this, p.outside, pth.join(p.target, "evil"));

            return archive(["evil/pwned.txt"])
                .extractAllToAsync(p.target, true, false)
                .then(
                    () => assert.fail("extractAllToAsync wrote through a symlink inside the target"),
                    (err) => {
                        assert.ok(IN_THE_WAY.test(err.message), err.message);
                        assert.deepStrictEqual(listing(p.outside), []);
                    }
                );
        });

        it("does not overwrite the file a symlinked entry path points to", function (done) {
            const p = layout();
            const victim = pth.join(p.outside, "victim.txt");
            fs.writeFileSync(victim, "ORIGINAL");
            fileLink(this, victim, pth.join(p.target, "victim.txt"));

            archive(["victim.txt"]).extractAllToAsync(p.target, true, false, (err) => {
                try {
                    assert.ok(err, "extractAllToAsync must report an error");
                    assert.ok(IN_THE_WAY.test(err.message), err.message);
                    assert.strictEqual(fs.readFileSync(victim, "utf8"), "ORIGINAL");
                    done();
                } catch (e) {
                    done(e);
                }
            });
        });

        it("reports an error instead of creating a directory entry through a symlinked directory", function () {
            const p = layout();
            dirLink(this, p.outside, pth.join(p.target, "evil"));

            const errors = [];
            return new Promise((resolve) => {
                // the directory pass reports the failure and goes on with the file pass,
                // so the callback may fire more than once: collect them all
                archive(["evil/sub/", "evil/sub/pwned.txt"]).extractAllToAsync(p.target, true, false, (err) => {
                    errors.push(err);
                    setTimeout(resolve, 50);
                });
            }).then(() => {
                assert.ok(errors[0], "extractAllToAsync must report an error");
                assert.ok(
                    errors.every((err) => err),
                    "extractAllToAsync must never report success"
                );
                assert.deepStrictEqual(listing(p.outside), []);
            });
        });

        it("still extracts when no link is in the way", function () {
            const p = layout();
            return archive(["dir/", "dir/file.txt"])
                .extractAllToAsync(p.target, true, false)
                .then(() => {
                    assert.strictEqual(fs.readFileSync(pth.join(p.target, "dir", "file.txt"), "utf8"), "PWNED");
                });
        });
    });
});
