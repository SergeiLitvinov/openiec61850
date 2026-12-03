/* Project-authored black-box probe using only the upstream public API.
 * Filestore fixtures big, small and empty are supplied by the supervising test.
 * Prints outcomes rather than treating the comparison peer as a normative oracle. */
static void file_bytes(void *parameter, int32_t handle, uint8_t *bytes, uint32_t count)
{
    (void) handle;
    (void) bytes;
    *(uint64_t *) parameter += count;
}

static void file_probe(MmsConnection connection)
{
    const char *names[] = {"small", "empty", "big"};
    for (unsigned i = 0; i < 3; i++) {
        MmsError error;
        uint32_t size = 0;
        uint64_t modified = 0, received = 0;
        int32_t handle = MmsConnection_fileOpen(connection, &error, names[i], 0, &size, &modified);
        printf("FILE OPEN %s error=%d size=%u\n", names[i], error, size);
        if (error != MMS_ERROR_NONE) continue;
        unsigned chunks = 0;
        bool more;
        do {
            more = MmsConnection_fileRead(connection, &error, handle, file_bytes, &received);
            chunks++;
        } while (more && error == MMS_ERROR_NONE && chunks < 1024);
        printf("FILE READ %s error=%d bytes=%llu chunks=%u more=%d\n",
            names[i], error, (unsigned long long) received, chunks, more);
        MmsConnection_fileClose(connection, &error, handle);
        printf("FILE CLOSE %s error=%d\n", names[i], error);
    }
    MmsError error;
    MmsConnection_fileRename(connection, &error, "small", "renamed");
    printf("FILE RENAME error=%d\n", error);
}
