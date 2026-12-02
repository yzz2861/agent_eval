import unittest
from io import BytesIO

import bottle


BOUNDARY = 'quote-review-boundary'


class TrackingStream(BytesIO):
    def __init__(self):
        BytesIO.__init__(self)
        self.close_count = 0

    def close(self):
        self.close_count += 1
        BytesIO.close(self)


class FailingReadStream(TrackingStream):
    def read(self, *args):
        raise IOError('archive read failed')


def multipart_body(fields=(), files=(), broken_tail=False):
    lines = []
    boundary = '--' + BOUNDARY
    for name, value in fields:
        lines.append(boundary.encode())
        lines.append(('Content-Disposition: form-data; name="%s"' % name).encode())
        lines.append(b'')
        lines.append(value.encode('utf8') if isinstance(value, str) else value)
    for name, filename, content in files:
        lines.append(boundary.encode())
        lines.append(('Content-Disposition: form-data; name="%s"; filename="%s"' %
                      (name, filename)).encode())
        lines.append(b'Content-Type: application/octet-stream')
        lines.append(b'')
        lines.append(content.encode('utf8') if isinstance(content, str) else content)
    if broken_tail:
        return b'\r\n'.join(lines) + b'\r\n' + boundary.encode()
    lines.append(boundary.encode() + b'--')
    lines.append(b'')
    return b'\r\n'.join(lines)


def form_request(body):
    environ = {
        'REQUEST_METHOD': 'POST',
        'CONTENT_TYPE': 'multipart/form-data; boundary=' + BOUNDARY,
        'CONTENT_LENGTH': str(len(body)),
        'wsgi.input': BytesIO(body),
    }
    return bottle.BaseRequest(environ)


class TestSelectiveForms(unittest.TestCase):
    def test_pre_review_only_opens_quote_and_keeps_text_order(self):
        fields = [('note', 'vendor'), ('tag', 'first'), ('tag', 'second')]
        files = [('quote', 'quote.txt', b'quote-data'),
                 ('drawing', 'drawing.bin', b'drawing-data')]
        opened = []
        streams = []

        def provider(name):
            opened.append(name)
            stream = TrackingStream()
            streams.append(stream)
            return stream

        request = form_request(multipart_body(fields=fields, files=files))
        with request.read_form(retain=['quote'], file_provider=provider) as form:
            opened_on_entry = list(opened)
            self.assertEqual(['quote'], opened_on_entry)
            self.assertEqual('vendor', form['note'])
            self.assertEqual(['first', 'second'], form.getall('tag'))
            self.assertNotIn('drawing', form)
            self.assertEqual(b'quote-data', form['quote'].file.read())

        self.assertEqual(opened_on_entry, opened)
        self.assertEqual(1, len(streams))
        self.assertEqual(1, streams[0].close_count)

    def test_archive_failure_closes_both_same_name_uploads_once(self):
        files = [('drawing', 'first.bin', b'first'),
                 ('drawing', 'second.bin', b'second')]
        opened = []
        streams = []

        def provider(part):
            opened.append(part.filename)
            stream = TrackingStream()
            streams.append(stream)
            return stream

        request = form_request(multipart_body(files=files, broken_tail=True))
        with self.assertRaises(bottle.MultipartError):
            request.read_form(retain=['drawing'], file_provider=provider)

        self.assertEqual(['first.bin', 'second.bin'], opened)
        self.assertEqual(2, len(streams))
        self.assertEqual([1, 1], [stream.close_count for stream in streams])

    def test_archive_read_failure_closes_retained_uploads_on_exit(self):
        files = [('drawing', 'first.bin', b'first'),
                 ('drawing', 'second.bin', b'second')]
        streams = []

        def provider(part):
            stream = FailingReadStream()
            streams.append(stream)
            return stream

        request = form_request(multipart_body(files=files))
        with self.assertRaises(IOError):
            with request.read_form(retain=['drawing'], file_provider=provider) as form:
                for upload in form.getall('drawing'):
                    upload.file.read()

        self.assertEqual(2, len(streams))
        self.assertEqual([1, 1], [stream.close_count for stream in streams])

    def test_unselected_file_does_not_call_provider(self):
        calls = []

        def provider(*args):
            calls.append(args)
            return BytesIO()

        request = form_request(multipart_body(
            fields=[('note', 'kept')],
            files=[('drawing', 'drawing.bin', b'x' * 1024)]))
        form = request.POST(retain=set(), file_provider=provider)
        self.assertEqual('kept', form['note'])
        self.assertNotIn('drawing', form)
        self.assertEqual([], calls)


if __name__ == '__main__':
    unittest.main()
