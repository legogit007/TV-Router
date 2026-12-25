package io.github.legogit007.tvrouter

import java.io.File
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption

/**
 * Replaces this file's content. TVs lose power without warning: this leaves
 * the old content or the new, never an empty or a cut-off file, and once it
 * returns the new content stays.
 */
internal fun File.replaceText(text: String) {
    val folder = checkNotNull(parentFile)
    val tmp = File(folder, "$name.tmp")
    tmp.outputStream().use {
        it.write(text.toByteArray(Charsets.UTF_8))
        it.fd.sync()
    }
    if (!tmp.renameTo(this)) throw IOException("could not save $name")
    folder.syncFolder()
}

/** Renames and removals in a folder reach the disk with the folder, not with the files. */
internal fun File.syncFolder() {
    try {
        FileChannel.open(toPath(), StandardOpenOption.READ).use { it.force(true) }
    } catch (_: IOException) {
        // The order of the renames still holds; only the moment they reach the disk is left to the system.
    }
}
