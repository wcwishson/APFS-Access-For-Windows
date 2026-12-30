#pragma once

apfsaccess::rw::MetadataStore::MutationRequest NativeCallbackRequest(
    apfsaccess::rw::MetadataStore::MutationOperation operation, const std::wstring& path,
    std::uint64_t length = 0, std::uint64_t offset = 0,
    const std::wstring& secondary = L"", std::span<const std::byte> payload = {})
{
    apfsaccess::rw::MetadataStore::MutationRequest request;
    request.operation = operation;
    request.path = path;
    request.secondary_path = secondary;
    request.offset = offset;
    request.length = length;
    request.inline_payload.assign(payload.begin(), payload.end());
    return request;
}

