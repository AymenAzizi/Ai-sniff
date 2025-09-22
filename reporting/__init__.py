"""
Reporting package for network sniffing tool.
"""
try:
    # Try to import the full-featured report generator
    from reporting.generator import ReportGenerator
    __all__ = ['ReportGenerator']
except ImportError:
    try:
        # Fall back to basic report generator if WeasyPrint is not available
        from reporting.basic_generator import BasicReportGenerator as ReportGenerator
        __all__ = ['ReportGenerator']
    except ImportError:
        # Define a dummy report generator if all else fails
        import logging
        logger = logging.getLogger('network_spy.reporting')
        logger.warning("No report generator available. Reports will not be generated.")

        class DummyReportGenerator:
            def __init__(self, *args, **kwargs):
                pass

            def start(self):
                pass

            def stop(self):
                pass

            def generate_report(self, *args, **kwargs):
                logger.warning("Report generation not available.")
                return None

        ReportGenerator = DummyReportGenerator
        __all__ = ['ReportGenerator']
