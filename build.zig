const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const zose_mod = b.addModule("zose", .{
        .root_source_file = b.path("src/zose.zig"),
        .target = target,
        .optimize = optimize,
    });

    const testdata_mod = b.createModule(.{
        .root_source_file = b.path("testdata/mod.zig"),
    });
    zose_mod.addImport("testdata", testdata_mod);

    const tests = b.addTest(.{
        .root_module = zose_mod,
    });
    const run_tests = b.addRunArtifact(tests);

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_tests.step);
}
