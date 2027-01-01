from pathlib import Path
def run():
    folder=Path(__file__).parent/'private/soc49/parts'
    parts=["qa48base","journal48initial","journal48hist","journal48server","journal48net","journal48live","journal48load","journal48ops","journal48restore","journal48agents","journal49real","journal48usb","journal48asa","journalField","journalStdLoad","journalFieldScreens","journalClock","journalWinTrust","journal48end"]
    src='\n'.join((folder/(k+'.py')).read_text(encoding='utf8') for k in parts)
    src+='\n'+"initial()\ndirectory_tests()\nfirst_server()\nauto()\nhost_edit()\nnetworking()\nexercise()\nconsole_checks()\nsaved_objects()\nload_tests()\nserver_actions()\nrecovered()\nphysical()\nreplay()\nlocal_windows()\nlinked_alerts()\nhotplug()\nasav()\npaths()\nfield_tests()\nstandard_install()\nstandard_load()\nfield_screens()\nvmclock()\nendpoint_browser()\nlimitations()\nfinish()"+'\nprint(len(checks),Counter(x["status"] for x in checks))\n'
    q=Path(__file__).with_name('journal49.py')
    q.write_text(src,encoding='utf8',newline='\n')
    exec(compile(src,str(q),'exec'),dict(__file__=str(q),__name__='__main__'))
run()